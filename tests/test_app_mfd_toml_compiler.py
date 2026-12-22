"""QEMU SH-4 execution tests for the native on-device TOML -> MFDC v3 compiler."""

from __future__ import annotations

import math
from pathlib import Path
import shutil
import struct
from typing import TYPE_CHECKING, Any, cast
import zlib

import pytest

from tools.app_mfd_stage1 import DEFAULT_STAGE1_MFD1
from tools.app_mfd_toml_compiler import (
    DEFAULT_TOML_COMPILER_BIN,
    EXPECTED_TOML_COMPILER_SHA256,
    TOML_COMPILER_SIZE,
    TOML_COMPILER_VA,
    load_toml_compiler_blob,
    run_toml_compiler_in_qemu,
    sha256_bytes,
)
from tools.app_mfd_v6_config_module import (
    DEFAULT_V6_CODE_BIN,
    INPUT_VALUE_TABLE_VA,
    V6_CONFIG_USB_PATH,
    V6_EXT_INPUT_PTR_VA,
    V6_HDD_CFG_PATH,
    V6_HDD_LAY_PATH,
    V6_RT_BASE_VA,
    V6_TOML_OVERRIDE_VA,
    V6_USB_BIN_PATH,
    V6_USB_TOML_PATH,
    _V6AbiHooks,
    build_v6_mfdm,
)
from tools.mfd_config import (
    COMP_OP_AVG,
    DESC_FLAG_BIG_ENDIAN,
    DESC_FLAG_COMPUTED,
    DESC_FLAG_NO_PUBLISH,
    UI_STRING_TABLE_VA,
    compile_mfd_config_toml,
    encode_mfd_text,
    evaluate_descriptor_fixed_point,
)
from tools.mfd_config import parse_mfdc as _raw_parse_mfdc
from tools.qemu_sh4_execution import (
    CONTROL_BASE,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    STAGE1_BUFFER,
    STAGE1_CALLBACK,
    STAGE1_ENTRY,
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
DEFAULT_BASE_TOML = ROOT / "configs" / "custom-mfd.toml"


def _require_toml_compiler_blob() -> Path:
    path = ROOT / DEFAULT_TOML_COMPILER_BIN
    if not path.is_file():
        pytest.skip(f"{DEFAULT_TOML_COMPILER_BIN} not built")
    return path


def _require_toml_compiler_qemu() -> str:
    _require_toml_compiler_blob()
    qemu_bin = shutil.which("qemu-system-sh4")
    if qemu_bin is None:
        pytest.skip("qemu-system-sh4 not installed")
    return qemu_bin


def parse_mfdc(blob: bytes) -> dict[str, Any]:
    return cast("dict[str, Any]", _raw_parse_mfdc(blob))


def _decode_str_table(parsed: dict[str, Any]) -> dict[int, bytes]:
    pool = parsed["str_pool"]
    assert isinstance(pool, bytes)
    out: dict[int, bytes] = {}
    for sid, off in parsed["str_binds"]:
        end = pool.index(0, off)
        out[sid] = pool[off:end]
    return out


def _r32(rem: GdbRemote, va: int) -> int:
    return struct.unpack("<I", rem.read_memory(va, 4))[0]


def _seed_app_globals(
    rem: GdbRemote,
    mfd1: bytes,
    base_mfdc: bytes,
    compiler_blob: bytes,
    *,
    clear_override: bool = False,
) -> None:
    rem.write_memory(CONTROL_BASE, bytes(0x1000))
    rem.write_memory(STAGE1_BUFFER, mfd1)
    rem.write_memory(INPUT_VALUE_TABLE_VA, bytes(33 * 12))
    rem.write_memory(UI_STRING_TABLE_VA + 0x4580 * 4, bytes(0x700 * 4))
    rem.write_memory(0x0A170CE8, struct.pack("<I", 1))
    rem.write_memory(0x0A171788, struct.pack("<I", 4))
    rem.write_memory(0x0C821DFC, bytes(11 * 28))
    rem.write_memory(
        0x09990D3C, struct.pack("<III", 0x091EF698, 0x091EF830, 0x091EFCC0)
    )
    for va, val in (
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
        rem.write_memory(va, struct.pack("<I", val))
    for va, hval in (
        (0x0A170CE4, 33),
        (0x091E3250, 0x3100),
        (0x091E36C8, 0x880A),
        (0x091E3732, 0x880B),
        (0x091E3848, 0x880B),
        (0x091E42BE, 0x880A),
        (0x091E42D0, 0x880B),
    ):
        rem.write_memory(va, struct.pack("<H", hval))
    for row_i, sc_id in enumerate((1, 2, 5, 6, 7, 8, 9, 10, 11, 3, 4)):
        rem.write_memory(
            0x0A171B32 + row_i * 16, struct.pack("<8H", sc_id, 0, 0, 0, 0, 0, 0, 0)
        )
    # Place embedded default MFDC at 0x098D9300 and native TOML compiler at 0x098DB800
    rem.write_memory(0x098D9300, base_mfdc)
    rem.write_memory(TOML_COMPILER_VA, compiler_blob)
    if clear_override:
        rem.write_memory(V6_TOML_OVERRIDE_VA, struct.pack("<I", 0))


def _boot_stage1_v6(remote: GdbRemote, hooks: _V6AbiHooks, prefix: str) -> None:
    for suffix, arg4 in (("init", 0), ("load", 1), ("act", 0)):
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: arg4, 5: CONTROL_BASE})
        run_with_hooks(remote, hooks, f"{prefix}_{suffix}")


def _assert_e2e_case1_egt(
    rc1: int,
    blob1: bytes,
    base_blob: bytes,
    base_parsed: dict[str, Any],
    occupied_sid: int,
) -> None:
    assert rc1 > len(base_blob)
    assert rc1 == len(blob1)
    p1 = parse_mfdc(blob1)
    assert 0x6F8 in p1["can_ids"]
    assert list(p1["can_ids"]) == sorted(set(p1["can_ids"]))
    assert len(p1["descriptors"]) == len(base_parsed["descriptors"]) + 1

    max_base_cid = max(es.content_id for es in base_parsed["ext_slots"])
    egt_cid = max_base_cid + 1
    egt_desc = p1["descriptors"][-1]
    assert egt_desc.can_id == 0x6F8
    assert egt_desc.target_ext_id == egt_cid + 1
    assert egt_desc.flags & DESC_FLAG_BIG_ENDIAN
    assert not (egt_desc.flags & DESC_FLAG_NO_PUBLISH)
    assert egt_desc.timeout_ticks == 150

    payload_880c = struct.pack(">H", 9200) + b"\x00" * 6
    valid, val = evaluate_descriptor_fixed_point(egt_desc, payload_880c)
    assert valid is True
    assert val == 880

    strs1 = _decode_str_table(p1)
    assert occupied_sid not in strs1
    egt_vm = next(v for v in p1["view_metas"] if v.content_id == egt_cid)
    assert strs1[egt_vm.title_sid] == b"EGT B1"
    assert strs1[egt_vm.picker_sid] == b"Exhaust Temp B1"
    assert strs1[egt_vm.unit_sid] == encode_mfd_text("°C")
    assert (egt_vm.min_val, egt_vm.max_val, egt_vm.warn_high, egt_vm.warn_low) == (
        200,
        1000,
        880,
        -0x80000000,
    )

    egt_ext = next(es for es in p1["ext_slots"] if es.content_id == egt_cid)
    for idx, expected in (
        (0, float(egt_cid)),
        (1, 200.0),
        (2, 1000.0),
        (3, 200.0),
        (4, 880.0),
        (7, 200.0),
        (8, 1000.0),
    ):
        assert math.isclose(egt_ext.scale[idx], expected, rel_tol=1e-5)
    assert strs1[egt_ext.res[2]] == b"200"
    assert strs1[egt_ext.res[6]] == b"1000"
    assert (egt_ext.res[7], egt_ext.res[8], egt_ext.res[11]) == (
        0xFFFFFFFF,
        0xFFFFFFFF,
        0xFFFFFFFF,
    )

    pg4 = p1["page_defs"][3]
    assert pg4.layout_kind == 1
    assert (pg4.cids[1], pg4.views[1]) == (egt_cid, 2)
    assert (pg4.cids[2], pg4.views[2]) == (45, 1)
    assert (pg4.cids[6], pg4.views[6]) == (44, 3)


def _assert_e2e_cases2_to_8(
    results: list[tuple[int, bytes]], base_parsed: dict[str, Any]
) -> None:
    max_base_cid = max(es.content_id for es in base_parsed["ext_slots"])
    rc2, blob2 = results[1]
    assert rc2 > 0
    p2 = parse_mfdc(blob2)
    assert 0x5A0 in p2["can_ids"]
    assert list(p2["can_ids"]) == sorted(set(p2["can_ids"]))
    for d_old, d_new in zip(
        base_parsed["descriptors"], p2["descriptors"], strict=False
    ):
        assert d_old.can_id == d_new.can_id
    fp_ext = next(es for es in p2["ext_slots"] if es.content_id == max_base_cid + 1)
    strs2 = _decode_str_table(p2)
    assert strs2[fp_ext.res[2]] == b"0"
    assert fp_ext.res[3] == 0xFFFFFFFF
    assert strs2[fp_ext.res[4]] == b"300"
    assert fp_ext.res[5] == 0xFFFFFFFF
    assert strs2[fp_ext.res[6]] == b"600"

    rc3, blob3 = results[2]
    assert rc3 > 0
    p3 = parse_mfdc(blob3)
    d_b1, d_b2, d_avg = p3["descriptors"][-3:]
    assert d_b1.flags & DESC_FLAG_NO_PUBLISH
    assert d_b2.flags & DESC_FLAG_NO_PUBLISH
    assert d_avg.flags & DESC_FLAG_COMPUTED
    assert not (d_avg.flags & DESC_FLAG_NO_PUBLISH)
    assert d_avg.can_id_idx == COMP_OP_AVG
    base_d_cnt = len(base_parsed["descriptors"])
    assert (d_avg.start_byte, d_avg.start_bit) == (base_d_cnt, base_d_cnt + 1)
    avg_cid = max_base_cid + 1
    avg_vm = next(v for v in p3["view_metas"] if v.content_id == avg_cid)
    assert (
        avg_vm.fmt,
        avg_vm.min_val,
        avg_vm.max_val,
        avg_vm.warn_low,
        avg_vm.warn_high,
    ) == (2, 1000, 10000, 1500, 9000)
    avg_ext = next(es for es in p3["ext_slots"] if es.content_id == avg_cid)
    for idx, expected in ((1, 1000.0), (2, 10000.0), (3, 1500.0), (4, 9000.0)):
        assert math.isclose(avg_ext.scale[idx], expected, rel_tol=1e-5)

    rc4, blob4 = results[3]
    assert rc4 > 0
    p4 = parse_mfdc(blob4)
    strs4 = _decode_str_table(p4)
    afr_vm = next(v for v in p4["view_metas"] if v.content_id == 45)
    assert strs4[afr_vm.title_sid] == b"WIDEBAND"
    assert afr_vm.warn_high == 152
    afr_ext = next(es for es in p4["ext_slots"] if es.content_id == 45)
    assert math.isclose(afr_ext.scale[4], 152.0, rel_tol=1e-5)

    assert results[4] == (0, b"")
    assert results[5] == (-2, b"")
    assert results[6] == (-3, b"")
    assert results[7] == (-1, b"")


def test_toml_compiler_binary_identity() -> None:
    _require_toml_compiler_blob()
    blob = load_toml_compiler_blob(DEFAULT_TOML_COMPILER_BIN)
    assert len(blob) == TOML_COMPILER_SIZE
    assert sha256_bytes(blob) == EXPECTED_TOML_COMPILER_SHA256


def test_toml_compiler_end_to_end_in_qemu() -> None:
    _require_toml_compiler_qemu()
    base_cfg = compile_mfd_config_toml(DEFAULT_BASE_TOML)
    base_blob = base_cfg.binary
    base_parsed = parse_mfdc(base_blob)
    max_base_sid = max(sid for sid, _ in base_parsed["str_binds"])
    occupied_sid = max_base_sid + 1  # Force tc_alloc_sid to skip this SID!

    # Case 1: Add brand-new EGT sensor on new CAN ID 0x6F8 + UTF-8 "°C" + Page 4 override
    toml_egt = """
# User USB overlay: add external EGT CAN sensor on 0x6F8
[mfd]
default_timeout_ms = 1500

[signal.egt_b1]
can_id = 0x6F8
start_byte = 0
start_bit = 0
type = "U16"
byte_order = "big"
scale = 0.1
offset = -40.0
valid_min = -40
valid_max = 1200
clamp_min = 0
clamp_max = 1100
unit = "°C"

[slot.egt_b1]
signal = "egt_b1"
title = "EGT B1"
picker_title = "Exhaust Temp B1"
scale_min = 200.0
scale_max = 1000.0
warn_high = 880.0
ticks = ["200", "400", "600", "800", "1000"]
digital_format = "int"

[pages."4"]
layout = "6small"
slots = [
  "egt_b1:numeric",
  "afr_avg:dial",
  "water_temp:numeric",
  "eng_oil_temp:numeric",
  "active_map:numeric",
  "battery_v:eco_bar",
]
"""

    # Case 2: Insert CAN ID smaller than 0x6F7 (0x5A0) -> verify sorted can_ids + base remap
    toml_sorted_can = """
[signal.fp_sensor]
can_id = 0x5A0
start_byte = 2
type = "U16"
byte_order = "little"
scale = 0.5
offset = 0.0
unit = "kPa"

[slot.fp_sensor]
signal = "fp_sensor"
title = "FUEL PRES"
scale_min = 0.0
scale_max = 600.0
warn_low = 250.0
ticks = ["0", "300", "600"]
digital_format = "int"
"""

    # Case 3: Computed dual-bank average (egt_b1 + egt_b2 -> egt_avg, dec1)
    toml_computed = """
[signal.egt_b1]
can_id = 0x6F8
start_byte = 0
type = "U16"
byte_order = "big"
scale = 0.1
offset = -40.0

[signal.egt_b2]
can_id = 0x6F8
start_byte = 2
type = "U16"
byte_order = "big"
scale = 0.1
offset = -40.0

[computed.egt_avg]
op = "avg"
a = "egt_b1"
b = "egt_b2"
scale = 1.0
offset = 0.0
unit = "°C"

[slot.egt_avg]
signal = "egt_avg"
title = "EGT AVG"
scale_min = 100.0
scale_max = 1000.0
warn_low = 150.0
warn_high = 900.0
digital_format = "dec1"
"""

    # Case 4: Override existing custom slot (afr_avg = cid 45)
    toml_override = """
[slot.afr_avg]
title = "WIDEBAND"
warn_high = 15.2
"""

    # Case 5: Reset HDD config request
    toml_reset = """
[mfd]
reset_hdd_config = true
"""

    # Case 6: Malformed syntax
    toml_bad_syntax = """
[signal.broken
can_id = 0x6F8
"""

    # Case 7: Capacity overflow (> 16 signals)
    toml_overflow = "\n".join(
        f"[signal.s{i}]\ncan_id = 0x6F0\nstart_byte = 0\n" for i in range(17)
    )

    cases = [
        {"toml": toml_egt, "base_mfdc": base_blob, "occupied_sids": {occupied_sid}},
        {"toml": toml_sorted_can, "base_mfdc": base_blob},
        {"toml": toml_computed, "base_mfdc": base_blob},
        {"toml": toml_override, "base_mfdc": base_blob},
        {"toml": toml_reset, "base_mfdc": base_blob},
        {"toml": toml_bad_syntax, "base_mfdc": base_blob},
        {"toml": toml_overflow, "base_mfdc": base_blob},
        {"toml": "", "base_mfdc": b"NOPE" + b"\x00" * 136},  # bad base magic -> -1
    ]

    results = run_toml_compiler_in_qemu(cases)
    rc1, blob1 = results[0]
    _assert_e2e_case1_egt(rc1, blob1, base_blob, base_parsed, occupied_sid)
    _assert_e2e_cases2_to_8(results, base_parsed)


def _run_tr3_usb_reload_phase(
    remote: GdbRemote,
    hooks: _V6AbiHooks,
    svc_va: int,
    active_base: int,
    active_event: int,
) -> bytes:
    # 2. Live USB /x/MFD/config.toml on ALREADY-SUBSCRIBED CAN ID 0x6F0 + [pages."4"] override
    toml_live = """
[signal.oil_kpa]
can_id = 0x6F0
start_byte = 0
type = "U16"
byte_order = "big"
scale = 1.0
offset = 0.0
unit = "kPa"

[slot.oil_kpa]
signal = "oil_kpa"
title = "OIL KPA"
scale_min = 0.0
scale_max = 800.0
digital_format = "int"

[pages."4"]
layout = "6small"
slots = ["oil_kpa:numeric", "afr_avg:dial", "water_temp:numeric", "eng_oil_temp:numeric", "active_map:numeric", "battery_v:numeric"]
"""
    hooks.files[V6_USB_TOML_PATH] = toml_live.encode("utf-8")
    seed_registers(
        remote,
        pc=active_event,
        arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE},
    )
    _stop, regs = run_with_hooks(remote, hooks, "tr3_usb_toml_live")
    require_registers_preserved(regs, special=False, scenario="tr3_usb_toml_live")
    assert u32(regs[0]) == 0, (
        f"Live USB TOML reload failed: r0={regs[0]:#x}, err={_r32(remote, V6_RT_BASE_VA + 0x1C):#x}"
    )
    assert V6_HDD_CFG_PATH in hooks.files
    cached_live = parse_mfdc(hooks.files[V6_HDD_CFG_PATH])
    assert max(es.content_id for es in cached_live["ext_slots"]) == 51

    hooks.set_tick(1150)
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, hooks, "tr3_worker_swap_live")
    assert _r32(remote, V6_RT_BASE_VA + 0x0C) == 2
    assert _r32(remote, 0x0C821DFC + 3 * 28 + 4) == 51
    assert _r32(remote, 0x0C821DFC + 4) == 7

    # 3. USB /x/MFD/config.toml adding BRAND-NEW CAN ID 0x6FA (EGT) -> saves MFDCFG.bin, returns -1/err=6
    toml_egt = """
[signal.egt_b1]
can_id = 0x6FA
start_byte = 0
type = "U16"
byte_order = "big"
scale = 0.1
offset = -40.0
unit = "°C"

[slot.egt_b1]
signal = "egt_b1"
title = "EGT B1"
scale_min = 200.0
scale_max = 1000.0
warn_high = 880.0
digital_format = "int"
"""
    hooks.set_tick(1300)
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, hooks, "tr3_worker_expire_def")

    hooks.files[V6_USB_TOML_PATH] = toml_egt.encode("utf-8")
    seed_registers(
        remote,
        pc=active_event,
        arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE},
    )
    _stop, regs = run_with_hooks(remote, hooks, "tr3_usb_toml_new_can")
    require_registers_preserved(regs, special=False, scenario="tr3_usb_toml_new_can")
    assert u32(regs[0]) == 0xFFFFFFFF
    assert _r32(remote, V6_RT_BASE_VA + 0x1C) == 6
    hdd_egt_blob = hooks.files[V6_HDD_CFG_PATH]
    assert 0x6FA in parse_mfdc(hdd_egt_blob)["can_ids"]
    return hdd_egt_blob


def _run_tr3_reboot_and_reset_phase(
    remote: GdbRemote,
    mfdm: bytes,
    compiled_can_count: int,
    compiled_binary: bytes,
    hdd_egt_blob: bytes,
) -> None:
    svc_va = CONTROL_BASE + 0x50
    reboot_hooks = _V6AbiHooks(
        {
            "/x/MFDM": mfdm,
            V6_CONFIG_USB_PATH: compiled_binary,
            V6_HDD_CFG_PATH: hdd_egt_blob,
        },
        tick=2000,
    )
    _boot_stage1_v6(remote, reboot_hooks, "tr3_reboot")

    reg_cnt_after = _r32(remote, CONTROL_BASE + 0x4C)
    assert reg_cnt_after == compiled_can_count + 1
    reg_ids_after = struct.unpack(
        f"<{reg_cnt_after}H",
        remote.read_memory(CONTROL_BASE + 0xB0, reg_cnt_after * 2),
    )
    assert 0x6FA in reg_ids_after

    reboot_hooks.can_payload = struct.pack(">H", 9200) + b"\x00" * 6
    seed_registers(
        remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x6FA, 6: 0x0100, 7: 0}
    )
    run_with_hooks(remote, reboot_hooks, "tr3_reboot_cb_6fa")
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, reboot_hooks, "tr3_reboot_worker_6fa")
    ext_in_ptr = _r32(remote, V6_EXT_INPUT_PTR_VA)
    egt_status, egt_val = struct.unpack(
        "<Ii", remote.read_memory(ext_in_ptr + (51 - 34) * 12, 8)
    )
    assert egt_status == 2 and egt_val == 880

    active_base2 = _r32(remote, CONTROL_BASE + 0x10)
    active_event2 = _r32(remote, CONTROL_BASE + 0x14)
    reboot_hooks.files[V6_USB_TOML_PATH] = b"[mfd]\nreset_hdd_config = true\n"
    seed_registers(
        remote,
        pc=active_event2,
        arguments={4: 4, 5: active_base2, 6: svc_va, 7: CONTROL_BASE},
    )
    _stop, regs = run_with_hooks(remote, reboot_hooks, "tr3_reset_hdd")
    require_registers_preserved(regs, special=False, scenario="tr3_reset_hdd")
    assert u32(regs[0]) == 0
    assert reboot_hooks.files[V6_HDD_CFG_PATH] == b""
    assert _r32(remote, V6_RT_BASE_VA + 0x04) != 0


def test_track3_usb_toml_hdd_cache_and_mfdl_qemu() -> None:
    """End-to-end QEMU test: USB /x/MFD/config.toml -> HDD MFDCFG.bin -> cold-boot new CAN ID 0x6F8 + MFDL."""
    qemu_bin = _require_toml_compiler_qemu()
    code_path = ROOT / DEFAULT_V6_CODE_BIN
    mfd1_path = ROOT / DEFAULT_STAGE1_MFD1
    if not code_path.is_file() or not mfd1_path.is_file():
        pytest.skip("Assembled MFDM or MFD1 blob not present")

    compiled = compile_mfd_config_toml(DEFAULT_BASE_TOML)
    mfdm = build_v6_mfdm(compiled.can_ids, code_path=code_path)
    mfd1 = mfd1_path.read_bytes()
    compiler_blob = load_toml_compiler_blob(DEFAULT_TOML_COMPILER_BIN)
    svc_va = CONTROL_BASE + 0x50

    pal_words = [0] * 77
    pal_words[1] = 7
    body = struct.pack("<77I", *pal_words) + bytes(80) + bytes(240)
    assert len(body) == 628
    crc_leg = zlib.crc32(body) & 0xFFFFFFFF
    legacy_mfdlay = struct.pack("<4I", 0x4C44464D, 2, crc_leg, 0) + body
    assert len(legacy_mfdlay) == 644

    with QemuProcess(qemu_bin) as (remote, _supported):
        install_hooks(remote)
        remote.insert_breakpoint(0x0933FAA0)
        remote.write_memory(0x0933FAA0, b"\x09\x00\x09\x00")
        remote.insert_breakpoint(RETURN_SENTINEL)
        remote.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
        remote.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])
        _seed_app_globals(remote, mfd1, compiled.binary, compiler_blob)

        hooks = _V6AbiHooks(
            {
                "/x/MFDM": mfdm,
                V6_CONFIG_USB_PATH: compiled.binary,
                V6_HDD_LAY_PATH: legacy_mfdlay,
            },
            tick=1000,
        )
        _boot_stage1_v6(remote, hooks, "tr3")
        assert _r32(remote, CONTROL_BASE + 0x4C) == len(compiled.can_ids)
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        run_with_hooks(remote, hooks, "tr3_worker_lay")
        assert _r32(remote, 0x0C821DFC + 4) == 7

        active_base = _r32(remote, CONTROL_BASE + 0x10)
        active_event = _r32(remote, CONTROL_BASE + 0x14)
        hdd_egt_blob = _run_tr3_usb_reload_phase(
            remote, hooks, svc_va, active_base, active_event
        )
        _seed_app_globals(remote, mfd1, compiled.binary, compiler_blob)
        _run_tr3_reboot_and_reset_phase(
            remote, mfdm, len(compiled.can_ids), compiled.binary, hdd_egt_blob
        )


def test_toml_compiler_audit_regression_guards() -> None:
    """Verify audit fixes: warn flags, [computed]-before-[signal], cid bounds/collision, 64-bit f32 scales, 6-digit q16, and digital_format inheritance."""
    _require_toml_compiler_qemu()
    base_compiled = compile_mfd_config_toml(DEFAULT_BASE_TOML)
    toml_src = """
[computed.avg_pre]
op = "avg"
a = "sig_after_a"
b = "sig_after_b"

[signal.sig_after_a]
can_id = 0x6F0
start_byte = 1
type = "U16"
byte_order = "big"
scale = 0.000488
offset = 0.0
unit = "ms"

[signal.sig_after_b]
can_id = 0x6F3
start_byte = 4
type = "U16"
byte_order = "big"
scale = 0.000061
offset = 0.0
unit = "ratio"

[slot.explicit_hi]
content_id = 52
signal = "avg_pre"
title = "HI SCALE"
scale_min = 0.0
scale_max = 400.0
warn_low = 10.0
warn_high = 350.0
digital_format = "dec2"

[slot.auto_no_collide]
signal = "sig_after_a"
title = "AUTO CID"
scale_min = 0.0
scale_max = 8000.0
digital_format = "dec1"

[slot.tm_oil_pres]
signal = "sig_after_a"
"""
    res, out_bin = run_toml_compiler_in_qemu(
        [{"toml": toml_src, "base_mfdc": base_compiled.binary}]
    )[0]
    assert res > 0, f"TOML compiler rejected valid regression test TOML: res={res}"
    parsed = parse_mfdc(out_bin)

    # 1. warn_low / warn_high must set VM_FLAG_WARN_LOW (0x01) | VM_FLAG_WARN_HIGH (0x02)
    vm_by_cid = {vm.content_id: vm for vm in parsed["view_metas"]}
    assert (vm_by_cid[52].flags & 0x03) == 0x03, f"warn flags not set: {vm_by_cid[52]}"

    # 2. Auto-allocated slot uses lowest free cid from 34..63 bitmask -> gets cid 51 (skipping explicit 52)
    ext_by_cid = {es.content_id: es for es in parsed["ext_slots"]}
    assert 51 in ext_by_cid and 52 in ext_by_cid
    assert 64 not in ext_by_cid

    # 3. 64-bit scale_max * mult -> exact positive IEEE-754 float32 (400*100 = 40000.0, 8000*10 = 80000.0)
    sc52 = ext_by_cid[52].scale
    assert abs(sc52[2] - 40000.0) < 1.0, f"dec2 scale_max overflowed: {sc52[2]}"
    assert abs(sc52[4] - 35000.0) < 1.0, f"dec2 warn_high overflowed: {sc52[4]}"
    sc51 = ext_by_cid[51].scale
    assert abs(sc51[2] - 80000.0) < 1.0, f"dec1 scale_max overflowed: {sc51[2]}"

    # 4. 6-digit fractional q16: 0.000488 -> round(488*65536/1e6)=32, 0.000061 -> round(61*65536/1e6)=4
    #    sig_after_a is bound to BOTH slot 51 (dec1, mult=10 -> scale_fp=320) AND tm_oil_pres (cid=5 -> ext_id=6),
    #    PLUS dedicated NO_PUBLISH intermediate (in_mult=100 -> scale_fp=3200) for [computed.avg_pre]!
    #    sig_after_b gets dedicated NO_PUBLISH intermediate (in_mult=100 -> scale_fp=400)!
    new_descs = parsed["descriptors"][len(base_compiled.descriptors) :]
    desc_a = next(d for d in new_descs if d.target_ext_id == 52)  # cid 51 + 1
    desc_a_oil = next(
        d for d in new_descs if d.target_ext_id == 6
    )  # cid 5 (tm_oil_pres) + 1
    nopub_raw = [d for d in new_descs if d.target_ext_id == 0 and (d.flags & 0x10) == 0]
    desc_comp = next(d for d in new_descs if (d.flags & 0x10) != 0)
    assert desc_a.scale_fp == 320, (
        f"6-digit scale_fp mismatch for 0.000488*10: {desc_a}"
    )
    assert desc_a_oil.scale_fp == 320, (
        f"2nd slot inherited dec1 scale_fp mismatch: {desc_a_oil}"
    )
    assert sorted(d.scale_fp for d in nopub_raw) == [400, 3200]
    # 5. [computed] declared before [signal] resolved exact NO_PUBLISH intermediate indices (not display slots!)
    assert desc_comp.start_byte >= len(base_compiled.descriptors)
    assert desc_comp.start_bit >= len(base_compiled.descriptors)
    assert desc_comp.start_byte != desc_comp.start_bit
    assert parsed["descriptors"][desc_comp.start_byte].target_ext_id == 0
    assert parsed["descriptors"][desc_comp.start_bit].target_ext_id == 0
    # dec2 (mult=100) / in_mult(100) -> scale_fp == 1.0 (65536)
    assert desc_comp.scale_fp == 65536


def test_toml_compiler_second_pass_audit_guards() -> None:
    """Verify all second-pass audit fixes in SH-4 TOML compiler via QEMU execution."""
    _require_toml_compiler_qemu()
    base_compiled = compile_mfd_config_toml(DEFAULT_BASE_TOML)
    base_parsed = parse_mfdc(base_compiled.binary)

    # 1. Numeric-prefix slot names, fractional valid/clamp, bit_length before type,
    #    # comments in multiline arrays, multi-slot signal binding, default dial_fmt,
    #    view aliases (:default/:gradient_bar), warn preservation on scale override,
    #    explicit cid=63 + auto alloc, and [pages."10"] non-match!
    toml_ok = """
[signal.boost_bar]
can_id = 0x6F8
start_byte = 0
bit_length = 12
type = "S16"
byte_order = "big"
scale = 0.01
valid_min = -0.95
valid_max = 2.50
clamp_min = -0.90
clamp_max = 2.25

[slot.100_psi]
signal = "boost_bar"
title = "BOOST"
digital_format = "dec2"
ticks = [
  "-1", # vacuum
  "0",
  "2.5",
]

[slot.02_sensor]
signal = "boost_bar"
title = "BOOST INT"

[slot.cid63]
content_id = 63
title = "AT 63"

[slot.auto_after_63]
title = "AUTO FREE"

[slot.afr_avg]
content_id = 34
scale_min = 9.0
scale_max = 19.0

[pages."4"]
layout = "6small"
slots = [
  "water_temp:default", # stock auto view
  "eng_oil_temp:gradient_bar", # torque/gradient bar (6)
  "99:dial",
  "33:dial",
]

[pages."10"]
layout = "6small"
slots = ["water_temp:numeric"]
"""
    res, out_bin = run_toml_compiler_in_qemu(
        [{"toml": toml_ok, "base_mfdc": base_compiled.binary}]
    )[0]
    assert res > 0, f"Expected valid TOML compile, got rc={res}"
    parsed = parse_mfdc(out_bin)
    ext_by_cid = {es.content_id: es for es in parsed["ext_slots"]}

    # Numeric-prefix names got auto-allocated cids (51, 52), did NOT corrupt cid=2 or can_ids[]!
    assert (
        51 in ext_by_cid and 52 in ext_by_cid and 53 in ext_by_cid and 63 in ext_by_cid
    )
    assert list(parsed["can_ids"]) == sorted(set(parsed["can_ids"]))
    assert 0x6F8 in parsed["can_ids"]
    # New slot without explicit digital_format (02_sensor=52, cid63=63, auto_after_63=53) got dial_fmt=1 (INT)!
    assert parsed["dial_fmt"][51] == 3  # dec2
    assert parsed["dial_fmt"][52] == 1  # default DIAL_FMT_INT
    assert parsed["dial_fmt"][53] == 1
    assert parsed["dial_fmt"][63] == 1
    # Both 100_psi (cid=51 -> ext_id=52, dec2) and 02_sensor (cid=52 -> ext_id=53, int) got descriptors
    # with preserved bit_length=12 and fractional valid/clamp bounds!
    new_descs = parsed["descriptors"][len(base_compiled.descriptors) :]
    d51 = next(d for d in new_descs if d.target_ext_id == 52)
    d52 = next(d for d in new_descs if d.target_ext_id == 53)
    assert d51.bit_length == 12 and d52.bit_length == 12
    assert (d51.valid_min, d51.valid_max, d51.clamp_min, d51.clamp_max) == (
        -95,
        250,
        -90,
        225,
    )
    assert (d52.valid_min, d52.valid_max, d52.clamp_min, d52.clamp_max) == (
        -1,
        3,
        -1,
        2,
    )
    # afr_avg (cid=34) scale_min/scale_max override preserved base warn_low/warn_high (110.0, 158.0)!
    assert abs(ext_by_cid[34].scale[1] - 90.0) < 0.1
    assert abs(ext_by_cid[34].scale[2] - 190.0) < 0.1
    assert abs(ext_by_cid[34].scale[3] - 110.0) < 0.1
    assert abs(ext_by_cid[34].scale[4] - 158.0) < 0.1
    # Page 4 view aliases and invalid numeric cid rejection (99/33 -> 0)
    p4 = parsed["page_defs"][3]
    assert p4.views[1] == 0  # :default -> VIEW_AUTO
    assert p4.views[2] == 6  # :gradient_bar -> VIEW_TORQUE_BAR
    assert p4.cids[3] == 0 and p4.cids[4] == 0  # 99 and 33 rejected
    # [pages."10"] did NOT overwrite Page 1!
    assert parsed["page_defs"][0] == base_parsed["page_defs"][0]

    # 2. Error-rejection batch: Q16 overflow, double sign, scale_fp overflow,
    #    can_id > 0x7FF, U32, single-quoted strings, bitfield > 8 B, layout_subtype > 5
    bad_cases = [
        '[slot.big]\ntitle = "BIG"\nscale_max = 40000.0\n',
        '[slot.big2]\ntitle = "BIG2"\nscale_max = 32767.999999\n',
        '[slot.dbls]\ntitle = "DBL"\nscale_min = --5.0\n',
        '[signal.ovf]\ncan_id = 0x6F0\nstart_byte = 0\ntype = "U16"\nscale = 400.0\n[slot.ovf]\nsignal = "ovf"\ndigital_format = "dec2"\n',
        '[signal.badid]\ncan_id = 0x800\nstart_byte = 0\ntype = "U16"\n',
        '[signal.u32bad]\ncan_id = 0x6F0\nstart_byte = 0\ntype = "U32"\n',
        "[signal.sq]\ncan_id = 0x6F0\nstart_byte = 0\ntype = 'S16'\n",
        '[signal.oob_bf]\ncan_id = 0x6F0\nstart_byte = 7\ntype = "U16"\n',
        '[slot.bad_lsub]\ntitle = "X"\nlayout_subtype = 6\n',
    ]
    results = run_toml_compiler_in_qemu(
        [{"toml": t, "base_mfdc": base_compiled.binary} for t in bad_cases]
    )
    for idx, (rc, _buf) in enumerate(results):
        assert rc < 0, (
            f"Bad case #{idx} unexpectedly compiled with rc={rc}: {bad_cases[idx]!r}"
        )


def _run_invalid_usb_bin_rejections(
    remote: GdbRemote,
    hooks_17: _V6AbiHooks,
    compiled_binary: bytes,
    blob_17: bytes,
    bad_blob: bytes,
) -> None:
    active_base = _r32(remote, CONTROL_BASE + 0x10)
    active_event = _r32(remote, CONTROL_BASE + 0x14)
    svc_va = CONTROL_BASE + 0x50

    def _send_reload(tag: str) -> list[int]:
        seed_registers(
            remote,
            pc=active_event,
            arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE},
        )
        _stop, regs = run_with_hooks(remote, hooks_17, tag)
        return regs

    # 2. Oversized >= 16 KB USB config.toml rejected without falling back to config.bin
    hooks_17.files.pop(V6_CONFIG_USB_PATH, None)
    hooks_17.files[V6_USB_TOML_PATH] = b"# pad\n" * 3000
    hooks_17.files[V6_USB_BIN_PATH] = compiled_binary
    regs = _send_reload("oversized_toml")
    assert u32(regs[0]) == 0xFFFFFFFF
    assert _r32(remote, 0x0ECCD630 + 0x1C) == 2
    assert hooks_17.files[V6_HDD_CFG_PATH] == blob_17

    # 3a. Descriptor bitfield OOB
    hooks_17.files.pop(V6_USB_TOML_PATH)
    hooks_17.files[V6_USB_BIN_PATH] = bad_blob
    assert u32(_send_reload("bad_usb_bin")[0]) == 0xFFFFFFFF
    assert hooks_17.files[V6_HDD_CFG_PATH] == blob_17

    # 3b/3c/3c-2. OOB ui_sids, view_meta title_sid, ext_slot.res[9] title SID -> err=5
    for tag, hdr_off, rel_off, fmt, bad_val in (
        ("bad_ui_sid", 0x84, 17 * 2, "<H", 0xFFFF),
        ("bad_vm_sid", 0x78, 4, "<H", 0xFFFF),
        ("bad_es_res_sid", 0x34, 0x58, "<I", 0x00100000),
    ):
        mut = bytearray(compiled_binary)
        sec_off = struct.unpack_from("<I", mut, hdr_off)[0]
        struct.pack_into(fmt, mut, sec_off + rel_off, bad_val)
        struct.pack_into("<I", mut, 0x0C, zlib.crc32(mut[0x10:]) & 0xFFFFFFFF)
        hooks_17.files[V6_USB_BIN_PATH] = bytes(mut)
        assert u32(_send_reload(tag)[0]) == 0xFFFFFFFF
        assert _r32(remote, 0x0ECCD630 + 0x1C) == 5

    # 3d. Hot-reload disabling FLAG_PHASE_B_VIEWS restores stock hooks and clears hdd_loaded
    assert _r32(remote, 0x09990D3C) != 0x091EF698
    no_pb = bytearray(compiled_binary)
    old_flags = struct.unpack_from("<I", no_pb, 0x10)[0]
    struct.pack_into("<I", no_pb, 0x10, old_flags & ~0x20)
    pd_off = struct.unpack_from("<I", no_pb, 0x80)[0]
    no_pb[pd_off] ^= 1
    struct.pack_into("<I", no_pb, 0x0C, zlib.crc32(no_pb[0x10:]) & 0xFFFFFFFF)
    hooks_17.files[V6_USB_BIN_PATH] = bytes(no_pb)
    assert u32(_send_reload("reload_disable_pb")[0]) == 0
    seed_registers(
        remote,
        pc=active_event,
        arguments={4: 2, 5: active_base, 6: svc_va, 7: CONTROL_BASE},
    )
    run_with_hooks(remote, hooks_17, "worker_disable_pb")
    assert _r32(remote, 0x09990D3C) == 0x091EF698
    assert _r32(remote, 0x091E3C28) == 0x08A9A59C
    heap_buf = _r32(remote, 0x0ECCD630 + 0x10)
    assert remote.read_memory(heap_buf + 0x455C, 1)[0] == 0


def test_track3_mfdm_17_can_ids_and_invalid_cfg_isolation() -> None:
    """Verify 17-CAN-ID cold boot, rejection of oversized >=16KB TOML, and zero MFM1/HDD corruption on invalid MFDC."""
    qemu_bin = _require_toml_compiler_qemu()
    code_path = ROOT / DEFAULT_V6_CODE_BIN
    mfd1_path = ROOT / DEFAULT_STAGE1_MFD1
    if not code_path.is_file() or not mfd1_path.is_file():
        pytest.skip("Assembled MFDM or MFD1 blob not present")

    compiled = compile_mfd_config_toml(DEFAULT_BASE_TOML)
    mfdm = build_v6_mfdm(compiled.can_ids, code_path=code_path)
    mfd1 = mfd1_path.read_bytes()
    compiler_blob = load_toml_compiler_blob(DEFAULT_TOML_COMPILER_BIN)

    toml_17 = """
[signal.egt_b1]
can_id = 0x6F8
start_byte = 0
type = "U16"
byte_order = "big"
scale = 0.1
offset = -40.0
unit = "°C"

[signal.egt_b2]
can_id = 0x6F9
start_byte = 0
type = "U16"
byte_order = "big"
scale = 0.1
offset = -40.0
unit = "°C"

[slot.egt_b1]
signal = "egt_b1"
title = "EGT B1"
scale_min = 200.0
scale_max = 1000.0
digital_format = "int"

[slot.egt_b2]
signal = "egt_b2"
title = "EGT B2"
scale_min = 200.0
scale_max = 1000.0
digital_format = "int"
"""
    res17, blob_17 = run_toml_compiler_in_qemu(
        [{"toml": toml_17, "base_mfdc": compiled.binary}]
    )[0]
    assert res17 > 0
    assert len(parse_mfdc(blob_17)["can_ids"]) == 17

    bad_buf = bytearray(compiled.binary)
    descs_off = struct.unpack_from("<I", bad_buf, 0x20)[0]
    bad_buf[descs_off + 2] = 7
    bad_buf[descs_off + 4] = 16
    struct.pack_into("<I", bad_buf, 0x0C, zlib.crc32(bad_buf[0x10:]) & 0xFFFFFFFF)
    bad_blob = bytes(bad_buf)

    with QemuProcess(qemu_bin) as (remote, _caps):
        install_hooks(remote)
        remote.insert_breakpoint(0x0933FAA0)
        remote.write_memory(0x0933FAA0, b"\x09\x00\x09\x00")
        remote.insert_breakpoint(RETURN_SENTINEL)
        remote.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
        remote.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])

        # 1. Cold boot with 17-CAN-ID MFDCFG.bin -> Stage 1 subscribes all 17 CAN IDs
        _seed_app_globals(
            remote, mfd1, compiled.binary, compiler_blob, clear_override=True
        )
        hooks_17 = _V6AbiHooks(
            {
                "/x/MFDM": mfdm,
                V6_CONFIG_USB_PATH: compiled.binary,
                V6_HDD_CFG_PATH: blob_17,
            },
            tick=1000,
        )
        _boot_stage1_v6(remote, hooks_17, "c17")
        reg_cnt = _r32(remote, CONTROL_BASE + 0x4C)
        assert reg_cnt == 17
        reg_ids = struct.unpack(
            f"<{reg_cnt}H", remote.read_memory(CONTROL_BASE + 0xB0, reg_cnt * 2)
        )
        assert 0x6F8 in reg_ids and 0x6F9 in reg_ids

        _run_invalid_usb_bin_rejections(
            remote, hooks_17, compiled.binary, blob_17, bad_blob
        )

        # 3e. Verify fr_torque (cid=10) is Special-only (0x10) while active_map (cid=50) has universal views (0x2F)
        vm_by_cid = {vm.content_id: vm for vm in compiled.view_metas}
        assert vm_by_cid[10].capabilities == 0x10
        assert vm_by_cid[50].capabilities == 0x2F and vm_by_cid[50].fmt == 5

        # 4. Cold boot with malformed MFDCFG.bin on HDD falls back to factory MFDC
        _seed_app_globals(
            remote, mfd1, compiled.binary, compiler_blob, clear_override=True
        )
        hooks_bad = _V6AbiHooks(
            {
                "/x/MFDM": mfdm,
                V6_CONFIG_USB_PATH: compiled.binary,
                V6_HDD_CFG_PATH: bad_blob,
            },
            tick=2000,
        )
        _boot_stage1_v6(remote, hooks_bad, "bad_hdd")
        assert _r32(remote, CONTROL_BASE + 0x4C) == len(compiled.can_ids)


def _cross_validate_mfdc_in_qemu(
    qemu_bin: str, base_can_ids: tuple[int, ...], base_blob: bytes, out_ok: bytes
) -> None:
    code_path = ROOT / DEFAULT_V6_CODE_BIN
    mfd1_path = ROOT / DEFAULT_STAGE1_MFD1
    if not (code_path.is_file() and mfd1_path.is_file()):
        return
    mfdm = build_v6_mfdm(base_can_ids, code_path=code_path)
    mfd1 = mfd1_path.read_bytes()
    with QemuProcess(qemu_bin) as (remote, _caps):
        install_hooks(remote)
        remote.insert_breakpoint(0x0933FAA0)
        remote.write_memory(0x0933FAA0, b"\x09\x00\x09\x00")
        remote.insert_breakpoint(RETURN_SENTINEL)
        remote.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
        remote.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])
        remote.write_memory(CONTROL_BASE, bytes(0x200))
        remote.write_memory(STAGE1_BUFFER, mfd1)
        remote.write_memory(0x0ECCD500, bytes(0x900))
        remote.write_memory(UI_STRING_TABLE_VA + 0x4580 * 4, bytes(0x400 * 4))
        remote.write_memory(0x0A170880, bytes(12 * 32))
        remote.write_memory(0x0A171B32, bytes(0x40))
        remote.write_memory(
            0x09990D3C, struct.pack("<III", 0x091EF698, 0x091EF8BC, 0x091EFCC0)
        )
        remote.write_memory(0x091E3C28, struct.pack("<I", 0x08A9A59C))
        hooks = _V6AbiHooks(
            {"/x/MFDM": mfdm, V6_USB_BIN_PATH: base_blob},
            tick=1000,
        )
        _boot_stage1_v6(remote, hooks, "xval")
        hooks.files[V6_USB_BIN_PATH] = out_ok
        active_base = _r32(remote, CONTROL_BASE + 0x10)
        active_event = _r32(remote, CONTROL_BASE + 0x14)
        seed_registers(
            remote,
            pc=active_event,
            arguments={4: 4, 5: active_base, 6: CONTROL_BASE + 0x50, 7: CONTROL_BASE},
        )
        _stop, regs = run_with_hooks(remote, hooks, "xval_usb_reload")
        assert u32(regs[0]) == 0, (
            f"MFDM rejected TOML-compiled MFDC! last_err={_r32(remote, 0x0ECCD630 + 0x1C)}"
        )


def test_toml_compiler_third_pass_audit_guards() -> None:
    """Verify all third-pass audit fixes in SH-4 TOML compiler + cross-validation by live MFDM in QEMU."""
    qemu_bin = _require_toml_compiler_qemu()
    base_compiled = compile_mfd_config_toml(DEFAULT_BASE_TOML)
    base_blob = base_compiled.binary

    # 1. Valid comprehensive overlay with UTF-8 BOM, multiline unknown preload_can_ids,
    #    U08/S08 + little/big reset, computed with `sources = [...]` and mixed dec1/int display slots,
    #    [slot.speed] ext_slot[8] override, new slot without scale/title (auto 0..100 + name),
    #    [slot.0x10] non-hijack, layout="small6", stock names (none/accel_g/time_log), and ":g" guard!
    toml_ok = (
        "\ufeff"
        """
[mfd]
default_timeout_ms = 1500
preload_can_ids = [
  0x180, # comment inside ignored multiline array
  0x6F0,
]

[signal.egt_b1]
can_id = 0x6F0
start_byte = 3
type = "S08"
type = "U08"
byte_order = "big"
byte_order = "little"
scale = 1.0
offset = 0.0
valid_min = 0.0
valid_max = 255.0

[signal.egt_b2]
can_id = 0x6F0
start_byte = 4
type = "U08"
byte_order = "big"
scale = 1.0
offset = 0.0

[computed.egt_avg]
op = "avg"
sources = [
  "egt_b1", # comment in sources array
  "egt_b2",
]
scale = 1.0
offset = 0.0

[slot.egt_b1_disp]
signal = "egt_b1"
digital_format = "dec1"

[slot.egt_b2_disp]
signal = "egt_b2"
digital_format = "int"

[slot.egt_avg_disp]
signal = "egt_avg"
title = "EGT AVG"
scale_min = 0.0
scale_max = 250.0
digital_format = "dec1"

[slot.speed]
scale_min = 0.0
scale_max = 260.0
unit = "mph"

[slot.0x10]
title = "HEX NAME"

[pages."4"]
layout = "small6"
slots = [
  "none:dial",
  "water_temp:g",
  "eng_oil_temp:gradient_bar",
  "accel_g:auto",
  "time_log:auto",
  "0x10:numeric",
]
"""
    )

    # 2. All strict syntax/validation rejections (must return < 0, never emit broken MFDC!)
    bad_cases = [
        # op = "dv_dt" removed from SH-4 compiler (would fail MFDM v6_validate_can_subset)
        '[signal.a]\ncan_id = 0x6F0\n[computed.d]\nop = "dv_dt"\na = "a"\nb = "a"\n',
        # start_bit + bit_length > 32 (4 + 32 = 36 > 32)
        '[signal.s]\ncan_id = 0x6F0\nstart_byte = 0\nstart_bit = 4\nbit_length = 32\ntype = "S32"\n',
        # Scientific notation 1e-3 rejected (not silently parsed as 1.0!)
        "[signal.s]\ncan_id = 0x6F0\nscale = 1e-3\n",
        # Underscore separator 10_000 rejected (not silently parsed as 10!)
        "[slot.s]\nscale_min = 0\nscale_max = 10_000\n",
        # Hex prefix in Q16 float rejected
        "[signal.s]\ncan_id = 0x6F0\nscale = 0x10.5\n",
        # 32-bit integer overflow rejected
        "[signal.s]\ncan_id = 4294967396\n",
        # Unclosed ticks array at EOF
        '[slot.s]\nticks = ["0", "100"\n',
        # Unclosed page slots array at EOF
        '[pages."4"]\nslots = ["water_temp:numeric"\n',
        # Unclosed ignored multiline array at EOF
        "[mfd]\npreload_can_ids = [0x180\n",
        # Empty section name
        "[signal]\ncan_id = 0x6F0\n",
        '[slot.]\ntitle = "X"\n',
        # Invalid content_id = 64
        "[slot.bad]\ncontent_id = 64\n",
        # Unknown signal reference in [slot.*]
        '[slot.dead]\nsignal = "no_such_sig"\n',
        # Duplicate content_id across two [slot.*] sections
        "[slot.d1]\ncontent_id = 55\n[slot.d2]\ncontent_id = 55\n",
        # default_timeout_ms out of [10..655350]
        "[mfd]\ndefault_timeout_ms = -100\n",
        "[mfd]\ndefault_timeout_ms = 5\n",
        # scale_max <= scale_min (div-by-0 guard)
        "[slot.zero_span]\nscale_min = 100.0\nscale_max = 100.0\n",
        # valid_min > valid_max
        "[signal.inv]\ncan_id = 0x6F0\nvalid_min = 100.0\nvalid_max = 50.0\n",
        # Silent digital_format change on base slot without re-binding signal
        '[slot.afr_avg]\ndigital_format = "int"\n',
        # Invalid byte_order
        '[signal.bo]\ncan_id = 0x6F0\nbyte_order = "bad"\n',
    ]

    cases = [{"toml": toml_ok, "base_mfdc": base_blob}] + [
        {"toml": src, "base_mfdc": base_blob} for src in bad_cases
    ]
    results = run_toml_compiler_in_qemu(cases)

    rc_ok, out_ok = results[0]
    assert rc_ok > 0, f"Expected valid third-pass TOML to compile, got rc={rc_ok}"
    parsed = parse_mfdc(out_ok)
    ext_by_cid = {es.content_id: es for es in parsed["ext_slots"]}
    vm_by_cid = {vm.content_id: vm for vm in parsed["view_metas"]}

    # Verify U08/S08 reset: egt_b1 had S08 -> U08 & big -> little, so flags must have SIGNED=0 and BIG_ENDIAN=0
    new_descs = parsed["descriptors"][len(base_compiled.descriptors) :]
    d_b1_disp = next(d for d in new_descs if d.target_ext_id == 52)
    assert d_b1_disp.bit_length == 8
    assert (d_b1_disp.flags & 0x03) == 0, (
        f"Expected unsigned little-endian, got flags={d_b1_disp.flags:#x}"
    )
    # Verify computed egt_avg uses 100x NO_PUBLISH intermediates & divides scale_fp by 100:
    # mult=10 (dec1) / in_mult=100 -> round(65536*10/100) = 6554!
    d_comp = next(d for d in new_descs if (d.flags & 0x10) != 0)
    assert parsed["descriptors"][d_comp.start_byte].target_ext_id == 0
    assert parsed["descriptors"][d_comp.start_bit].target_ext_id == 0
    assert parsed["descriptors"][d_comp.start_byte].scale_fp == 6553600  # 1.0 * 100
    assert parsed["descriptors"][d_comp.start_bit].scale_fp == 6553600
    assert d_comp.scale_fp == 6554  # round(1.0 * 10 / 100 in Q16)
    # Verify [slot.speed] updated ext_slot[8] scale_max to 260.0!
    assert abs(ext_by_cid[8].scale[2] - 260.0) < 0.5
    # Verify new slot without scale_min/scale_max/title got non-zero default 0..100 & auto title SID
    assert vm_by_cid[51].min_val == 0 and vm_by_cid[51].max_val == 100
    assert vm_by_cid[51].title_sid != 0
    assert abs(ext_by_cid[51].scale[2] - 100.0) < 0.5
    # Verify [slot.0x10] got auto cid=54 (NOT stock cid=16!)
    assert 54 in ext_by_cid
    # Verify Page 4: layout=6small (1), none -> cid=1/view=0, :g -> VIEW_GRAPH(4), :gradient_bar -> 6,
    # accel_g -> 16, time_log -> 25, 0x10 -> 54!
    pd4 = parsed["page_defs"][3]
    assert pd4.layout_kind == 1
    assert pd4.cids[1:7] == (1, 2, 3, 16, 25, 54)
    assert pd4.views[1:7] == (0, 4, 6, 0, 0, 2)

    # All bad cases must be rejected (< 0)
    for idx, (rc, _blob) in enumerate(results[1:]):
        assert rc < 0, (
            f"Bad case #{idx} unexpectedly succeeded with rc={rc}: {bad_cases[idx]!r}"
        )

    # 3. Cross-validate SH-4 TOML compiler output directly through live MFDM v6_validate_cfg_buf in QEMU!
    _cross_validate_mfdc_in_qemu(qemu_bin, base_compiled.can_ids, base_blob, out_ok)

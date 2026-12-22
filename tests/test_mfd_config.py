"""Unit tests for tools/mfd_config.py unified TOML -> MFDC compiler and evaluator."""

from __future__ import annotations

from pathlib import Path
import struct
from typing import Any, cast
import zlib

import pytest

from tools.app_console_serial_adapter import DEFAULT_APP_PATH
from tools.app_localization_compare import X2J_IDX_TABLE_VA, X2J_JP_TABLE_VA
from tools.bench_can_trc_player import detect_v2_multiplexed_6f0
from tools.mfd_config import (
    ACTIVE_RESOURCES_BASE_VA,
    ACTIVE_SCALES_BASE_VA,
    DESC_FLAG_COMPUTED,
    DESC_FLAG_LOOKUP_MAP,
    DESC_FLAG_NO_PUBLISH,
    DIAL_FMT_DEC1,
    DIAL_FMT_INT,
    DIAL_FMT_SIGNED_INT,
    FLAG_STRIP_FUEL_ECO,
    FREE_STRING_ID_POOL,
    SLOT_KIND_GFORCE_RING_F32,
    MfdConfigError,
    compile_mfd_config_toml,
    evaluate_descriptor_fixed_point,
    q16_to_f32_bits,
)
from tools.mfd_config import parse_mfdc as _raw_parse_mfdc


def parse_mfdc(blob: bytes) -> dict[str, Any]:
    return cast("dict[str, Any]", _raw_parse_mfdc(blob))


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TOML = ROOT / "configs" / "custom-mfd.toml"


def test_compile_default_custom_mfd_toml_and_roundtrip() -> None:
    compiled = compile_mfd_config_toml(DEFAULT_TOML)
    parsed = parse_mfdc(compiled.binary)

    assert parsed["size_bytes"] == len(compiled.binary)
    assert (
        parsed["size_bytes"] < 12288
    )  # fits comfortably in reclaimed INDEX cave (19,440 B)
    assert len(parsed["view_metas"]) >= 25
    assert all(
        vm.min_sid > 0 and vm.mid_sid > 0 and vm.max_sid > 0
        for vm in parsed["view_metas"]
    )
    assert len(parsed["page_defs"]) == 11
    assert len(parsed["ui_sids"]) == 28
    # Page 3 (scene 3, idx 2) populated with 6-small preset (no empty Fuel Eco page)
    assert parsed["page_defs"][2].layout_kind == 1
    assert all(cid >= 2 for cid in parsed["page_defs"][2].cids[1:7])
    assert compiled.flags & FLAG_STRIP_FUEL_ECO
    assert compiled.new_subcpu_rx_count == 13
    assert len(compiled.can_ids) == 16
    assert (
        len(compiled.ext_slots) >= 18
    )  # Stage 2/Phase A/B custom dials + Speed(8) dial scale
    assert any(
        es.content_id == 50 and es.name == "active_map" for es in compiled.ext_slots
    )
    assert sum(1 for e in compiled.ext_slots if e.content_id >= 34) >= 16
    ext_cids = [es.content_id for es in parsed["ext_slots"]]
    assert ext_cids == sorted(ext_cids)
    assert {8, 34, 45, 50}.issubset(ext_cids)
    assert (
        10 not in ext_cids
    )  # fr_torque (cid=10) is Special-only [0..50]; active_map (cid=50) holds universal 1..5 views!
    assert parsed["dial_fmt"][5] == DIAL_FMT_DEC1  # tm_oil_pres -> AFR B1 (dec1)
    assert parsed["dial_fmt"][7] == DIAL_FMT_SIGNED_INT  # boost -> IGN TIMING
    assert parsed["dial_fmt"][2] == DIAL_FMT_INT  # water_temp
    assert parsed["dial_fmt"][34] == DIAL_FMT_DEC1  # Stage 2 AFR B2 (dec1)
    assert parsed["dial_fmt"][35] == DIAL_FMT_INT  # Stage 2 MAF FLOW (int)
    assert parsed["dial_fmt"][44] == DIAL_FMT_DEC1  # Battery V moved out of Fuel Eco
    assert parsed["dial_fmt"][45] == DIAL_FMT_DEC1  # Computed AFR AVG

    # Verify scale & title patches hit exact verified RAM tables
    patch_map = dict(compiled.ram_patches)
    # internal 5 (ext 6, tm_oil_pres -> AFR B1 10.0..18.0 x10 = 100.0..180.0)
    afr_scale_min = struct.unpack(
        "<f", struct.pack("<I", patch_map[ACTIVE_SCALES_BASE_VA + 5 * 0x24 + 4])
    )[0]
    afr_scale_max = struct.unpack(
        "<f", struct.pack("<I", patch_map[ACTIVE_SCALES_BASE_VA + 5 * 0x24 + 8])
    )[0]
    assert afr_scale_min == pytest.approx(100.0)
    assert afr_scale_max == pytest.approx(180.0)
    # Active resource index 8 is internal 5 (tm_oil_pres): word 9 is title, word 10 is unit
    title_sid = patch_map[ACTIVE_RESOURCES_BASE_VA + 8 * 0x30 + 9 * 4]
    unit_sid = patch_map[ACTIVE_RESOURCES_BASE_VA + 8 * 0x30 + 10 * 4]
    assert compiled.string_map[title_sid] == b"AFR B1"
    assert compiled.string_map[unit_sid] == b"AFR"

    # Active resource index 7 is internal 7 (boost -> IGN TIMING): linear 7-tick subtype=2
    boost_sub = patch_map[ACTIVE_RESOURCES_BASE_VA + 7 * 0x30 + 1 * 4]
    assert boost_sub == 2
    boost_ticks = [
        compiled.string_map[
            patch_map[ACTIVE_RESOURCES_BASE_VA + 7 * 0x30 + (2 + i) * 4]
        ]
        for i in range(7)
    ]
    assert boost_ticks == [b"-10", b"0", b"10", b"20", b"30", b"40", b"50"]

    # Verify Speed (ext 9), Gear (ext 21), and all 5 real G-force slots (ext 16..20) exist
    pub_exts = {
        d.target_ext_id
        for d in compiled.descriptors
        if not (d.flags & DESC_FLAG_NO_PUBLISH)
    }
    assert {9, 16, 17, 18, 19, 20, 21}.issubset(pub_exts)
    assert 14 not in pub_exts  # fuel_flow stripped!


def test_fixed_point_evaluator_matches_physical_values_and_graphs() -> None:
    compiled = compile_mfd_config_toml(DEFAULT_TOML)
    by_ext = {
        d.target_ext_id: d
        for d in compiled.descriptors
        if not (d.flags & DESC_FLAG_NO_PUBLISH)
    }

    # 0x551 coolant: raw 0x80 (128) - 40 = 88 C
    ok, val = evaluate_descriptor_fixed_point(
        by_ext[3], bytes([0x80, 0, 0, 0, 0, 0, 0, 0])
    )
    assert ok and val == 88

    # 0x6F3 AFR B1: raw 7350 (0x1CB6) * 0.002 = 14.700 -> dec1 = 147
    ok, val = evaluate_descriptor_fixed_point(
        by_ext[6], struct.pack(">HHHBb", 7350, 7350, 0, 0, 2)
    )
    assert ok and val == 147

    # 0x6F3 Active Map: M1 (raw 0) -> 0, M3 (raw 2) -> 25, M5 (raw 4) -> 50 on [0..50] bar
    ok1, val1 = evaluate_descriptor_fixed_point(
        by_ext[11], bytes([0, 0, 0, 0, 0, 0, 0, 0])
    )
    ok3, val3 = evaluate_descriptor_fixed_point(
        by_ext[11], bytes([0, 0, 0, 0, 0, 0, 0, 2])
    )
    ok5, val5 = evaluate_descriptor_fixed_point(
        by_ext[11], bytes([0, 0, 0, 0, 0, 0, 0, 4])
    )
    assert (ok1, val1) == (True, 0)
    assert (ok3, val3) == (True, 25)
    assert (ok5, val5) == (True, 50)

    # 0x6F0 Final Timing: signed -5 deg (0xFB) and +24 deg (0x18)
    ok, val = evaluate_descriptor_fixed_point(
        by_ext[8], bytes([0, 0, 0, 0x80, 0, 0xFB, 0, 0])
    )
    assert ok and val == -5
    ok, val = evaluate_descriptor_fixed_point(
        by_ext[8], bytes([0, 0, 0, 0x80, 0, 0x18, 0, 0])
    )
    assert ok and val == 24

    # 0x6F0 Engine Load: 0x80 (128) * 0.78125 = 100 %
    ok, val = evaluate_descriptor_fixed_point(
        by_ext[5], bytes([0, 0, 0, 0x80, 0, 0x18, 0, 0])
    )
    assert ok and val == 100

    # 0x6F7 Battery V (Stage 2 content_id 44 -> ext 45): raw 178 * 0.08 = 14.24 V -> dec1 = 142
    ok, val = evaluate_descriptor_fixed_point(
        by_ext[45], bytes([75, 142, 178, 0, 0, 0, 0, 0])
    )
    assert ok and val == 142

    # 0x280 Speed -> ext 9 packed_pair: 79.12 km/h -> 7912
    ok, val = evaluate_descriptor_fixed_point(
        by_ext[9], bytes([0, 0, 0, 0, 0x1E, 0xE8, 0, 0])
    )
    assert ok and val == 7912

    # 0x2A0 Lat G -> ext 19 bipolar graph [-1.5..+1.5] G: raw 0x8064 (+100 above 0x8000) -> -0.400 G
    assert by_ext[19].slot_kind == SLOT_KIND_GFORCE_RING_F32
    ok, bits = evaluate_descriptor_fixed_point(
        by_ext[19], bytes([0xFF, 0x80, 0x64, 0x80, 0x00, 0xFE])
    )
    assert ok
    fval = struct.unpack("<f", struct.pack("<I", bits))[0]
    assert fval == pytest.approx(-0.400, abs=1e-3)


def test_q16_to_f32_bits_exact_cases() -> None:
    for q16, expected in [
        (0, 0.0),
        (65536, 1.0),
        (-65536, -1.0),
        (98304, 1.5),
        (-98304, -1.5),
        (32768, 0.5),
        (-16384, -0.25),
    ]:
        bits = q16_to_f32_bits(q16)
        actual = struct.unpack("<f", struct.pack("<I", bits))[0]
        assert actual == pytest.approx(expected, abs=1e-6)


def test_custom_inline_signal_and_bad_crc_rejection(tmp_path: Path) -> None:
    toml = tmp_path / "custom.toml"
    toml.write_text(
        """
[mfd]
schema_version = 2

[signal.custom_wideband]
can_id = 0x321
start_byte = 2
bit_length = 16
type = "U16"
byte_order = "big"
scale = 0.01
offset = 0.0
valid_min = 9.0
valid_max = 22.0

[slot.boost]
signal = "custom_wideband"
title = "WIDEBAND"
unit = "AFR"
scale_min = 10.0
scale_max = 18.0
ticks = ["10", "12", "14", "16", "18"]
digital_format = "dec2"
""",
        encoding="utf-8",
    )
    compiled = compile_mfd_config_toml(toml)
    assert compiled.can_ids == (0x321,)
    ok, val = evaluate_descriptor_fixed_point(
        compiled.descriptors[0], bytes([0, 0, 0x05, 0xBE, 0, 0, 0, 0])
    )
    assert ok and val == 1470  # 0x05BE = 1470 * 0.01 * 100

    # Corrupt CRC -> must raise
    bad = bytearray(compiled.binary)
    bad[-1] ^= 0xFF
    with pytest.raises(MfdConfigError, match="CRC-32 mismatch"):
        parse_mfdc(bytes(bad))


def test_free_string_id_pool_strictly_null_in_stock_app() -> None:
    app_path = ROOT / DEFAULT_APP_PATH
    if not app_path.is_file():
        pytest.skip("Stock APP.BIN not present")
    app = app_path.read_bytes()
    base = 0x08002000
    for sid in FREE_STRING_ID_POOL:
        jp_ptr = struct.unpack_from("<I", app, X2J_JP_TABLE_VA - base + sid * 4)[0]
        idx_ptr = struct.unpack_from("<I", app, X2J_IDX_TABLE_VA - base + sid * 4)[0]
        assert jp_ptr == 0 and idx_ptr == 0


def test_compiler_hardening_rejects_u32_5byte_and_subcpu_overflow(
    tmp_path: Path,
) -> None:
    bad_u32 = tmp_path / "bad_u32.toml"
    bad_u32.write_text(
        """
[mfd]
schema_version = 2
[signal.big_u32]
can_id = 0x6F0
start_byte = 0
bit_length = 32
type = "U32"
[slot.water_temp]
signal = "big_u32"
""",
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match="unsigned 32-bit"):
        compile_mfd_config_toml(bad_u32)

    bad_5byte = tmp_path / "bad_5byte.toml"
    bad_5byte.write_text(
        """
[mfd]
schema_version = 2
[signal.wide]
can_id = 0x6F0
start_byte = 0
start_bit = 4
bit_length = 30
type = "S32"
[slot.water_temp]
signal = "wide"
""",
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match="32-bit extractor window"):
        compile_mfd_config_toml(bad_5byte)

    bad_rx = tmp_path / "bad_rx.toml"
    bad_rx.write_text(
        """
[mfd]
schema_version = 2
preload_can_ids = [0x6F0, 0x6F1, 0x6F2, 0x6F3, 0x6F4, 0x6F5, 0x6F6, 0x6F7, 0x6F8, 0x6F9, 0x6FA]
[signal.s0]
can_id = 0x6F0
start_byte = 0
bit_length = 8
type = "U08"
[slot.water_temp]
signal = "s0"
""",
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match="safe limit is 10"):
        compile_mfd_config_toml(bad_rx)

    # Reject s32 fixed-point overflow for raw_max on extreme zoom scale
    bad_s32_ovf = tmp_path / "bad_s32_ovf.toml"
    bad_s32_ovf.write_text(
        """
[mfd]
schema_version = 2
[signal.huge_u16]
can_id = 0x6F0
start_byte = 0
bit_length = 16
type = "U16"
scale = 100000.0
valid_min = 0.0
valid_max = 1000000.0
[slot.water_temp]
signal = "huge_u16"
""",
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match="s32 fixed-point"):
        compile_mfd_config_toml(bad_s32_ovf)

    # parse_mfdc must reject u32 wraparound in section offset and RAM word_cnt
    good = compile_mfd_config_toml(DEFAULT_TOML)
    bad_sec = bytearray(good.binary)
    struct.pack_into("<I", bad_sec, 0x1C, 0xFFFFFFFC)
    struct.pack_into("<I", bad_sec, 0x0C, zlib.crc32(bad_sec[0x10:]) & 0xFFFFFFFF)
    with pytest.raises(MfdConfigError, match="Invalid MFDC section offset"):
        parse_mfdc(bytes(bad_sec))

    bad_wc = bytearray(good.binary)
    r_off = struct.unpack_from("<I", bad_wc, 0x28)[0]
    sp_off = struct.unpack_from("<I", bad_wc, 0x2C)[0]
    p = r_off
    while p < sp_off:
        va_hdr = struct.unpack_from("<I", bad_wc, p)[0]
        if va_hdr & 1:
            p += 8
        else:
            struct.pack_into("<I", bad_wc, p + 4, 0x40000001)
            break
    struct.pack_into("<I", bad_wc, 0x0C, zlib.crc32(bad_wc[0x10:]) & 0xFFFFFFFF)
    with pytest.raises(MfdConfigError, match="Invalid MFDC RAM patch run length"):
        parse_mfdc(bytes(bad_wc))


def test_packed_slot_guard_strategy_validation_and_clip_rounding(
    tmp_path: Path,
) -> None:
    for packed_slot in ("fuel_range", "gear", "steering"):
        p = tmp_path / f"bad_{packed_slot}.toml"
        p.write_text(
            f"""
[mfd]
schema_version = 2
[signal.s0]
can_id = 0x6F0
start_byte = 0
bit_length = 8
type = "U08"
[slot.{packed_slot}]
signal = "s0"
""",
            encoding="utf-8",
        )
        with pytest.raises(MfdConfigError, match="multi-field packed bitmask"):
            compile_mfd_config_toml(p)

    # Speed rejects negative valid_min
    bad_spd = tmp_path / "bad_spd.toml"
    bad_spd.write_text(
        """
[mfd]
schema_version = 2
[signal.neg]
can_id = 0x6F0
start_byte = 0
bit_length = 8
type = "S08"
valid_min = -10.0
valid_max = 100.0
[slot.speed]
signal = "neg"
""",
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match="non-negative valid_min"):
        compile_mfd_config_toml(bad_spd)

    # Invalid timeout_ms and unknown strategy rejected cleanly
    bad_tmo = tmp_path / "bad_tmo.toml"
    bad_tmo.write_text(
        """
[mfd]
schema_version = 2
[signal.s0]
can_id = 0x6F0
start_byte = 0
bit_length = 8
type = "U08"
[slot.water_temp]
signal = "s0"
timeout_ms = 700000
""",
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match=r"timeout_ms must be in 10\.\.655350"):
        compile_mfd_config_toml(bad_tmo)

    bad_strat = tmp_path / "bad_strat.toml"
    bad_strat.write_text(
        """
[mfd]
schema_version = 2
[signal.s0]
can_id = 0x6F0
start_byte = 0
bit_length = 8
type = "U08"
[slot.water_temp]
signal = "s0"
invalid_strategy = "hold"
""",
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match="unknown invalid_strategy"):
        compile_mfd_config_toml(bad_strat)

    # Fractional valid_max (27.99 * 10 = 279.9) must ceil clip_max to 280.0 so ftrc in 0x091f28ac matches valid_max_i
    stft_toml = tmp_path / "stft.toml"
    stft_toml.write_text(
        f"""
[mfd]
schema_version = 2
catalog = "{(ROOT / "configs" / "signals-catalog.toml").resolve()}"
[slot.water_temp]
signal = "jk08a.stft_b1"
scale_min = -25.0
scale_max = 25.0
digital_format = "dec1"
""",
        encoding="utf-8",
    )
    comp = compile_mfd_config_toml(stft_toml)
    pmap = dict(comp.ram_patches)
    clip_max_f = struct.unpack(
        "<f", struct.pack("<I", pmap[ACTIVE_SCALES_BASE_VA + 2 * 0x24 + 8 * 4])
    )[0]
    assert clip_max_f == 280.0
    assert comp.descriptors[0].valid_max == 280


def test_graph_axis_small_orientation_and_big_labels(tmp_path: Path) -> None:
    """Verify Small bipolar axes run left->right / bottom->top and Big axes cover all 3 zoom levels."""
    g_toml = tmp_path / "graphs.toml"
    g_toml.write_text(
        """
[mfd]
schema_version = 2

[signal.afr]
can_id = 0x6F3
start_byte = 0
bit_length = 16
type = "U16"
scale = 0.002
valid_min = 8.0
valid_max = 22.0

[signal.timing]
can_id = 0x6F0
start_byte = 5
bit_length = 8
type = "S08"
scale = 1.0
valid_min = -40.0
valid_max = 70.0

[signal.load]
can_id = 0x6F0
start_byte = 3
bit_length = 8
type = "U08"
scale = 0.78125
valid_min = 0.0
valid_max = 200.0

[slot.absolute_g]
signal = "afr"
title = "AFR GRAPH"
graph_min = 10.0
graph_max = 18.0
graph_ticks = ["10", "14", "18"]

[slot.cornering_g]
signal = "timing"
title = "TIMING GRAPH"
graph_min = -10.0
graph_max = 50.0
graph_ticks = ["-10", "20", "50"]

[slot.accel_braking_g]
signal = "load"
title = "LOAD GRAPH"
graph_min = 0.0
graph_max = 160.0
graph_ticks = ["0", "80", "160"]
""",
        encoding="utf-8",
    )
    comp = compile_mfd_config_toml(g_toml)
    pmap = dict(comp.ram_patches)

    def label_at(va: int) -> str:
        assert va in pmap, f"Missing graph axis patch at {va:#010x}"
        return comp.string_map[pmap[va]].decode("ascii")

    # Small CORNERING G (TIMING GRAPH): left (-10) -> mid (20) -> right (50)
    assert (label_at(0x0A173A08), label_at(0x0A1739E4), label_at(0x0A173A2C)) == (
        "-10",
        "20",
        "50",
    )
    # Big CORNERING G 1.5G zoom: -10, 0, 20, 40, 50
    assert [
        label_at(va)
        for va in (0x0A174080, 0x0A1740A4, 0x0A1740EC, 0x0A174134, 0x0A174158)
    ] == ["-10", "0", "20", "40", "50"]
    # Small ACCEL/BRAKING G (LOAD GRAPH): bottom (0) -> mid (80) -> top (160)
    assert (label_at(0x0A175FEC), label_at(0x0A175FC8), label_at(0x0A176010)) == (
        "0",
        "80",
        "160",
    )
    # Big ACCEL/BRAKING G 1.5G zoom (requires whitelist >= 0x0A1766A0): bottom (0) -> mid (80) -> top (160)
    assert (label_at(0x0A1765F8), label_at(0x0A1765D4), label_at(0x0A176664)) == (
        "0",
        "80",
        "160",
    )
    # Big ABSOLUTE G (AFR GRAPH) 1.5G zoom: bottom (10) -> 12.7 -> 15.3 -> top (18)
    assert [
        label_at(va) for va in (0x0A174CEC, 0x0A174D10, 0x0A174D58, 0x0A174D7C)
    ] == ["10", "12.7", "15.3", "18"]


def test_stage2_custom_slots_auto_id_scenes_and_limits(tmp_path: Path) -> None:
    """Verify Stage 2 auto-assigned & explicit custom dial slots, scene references, and 30-slot ceiling."""
    cfg_path = tmp_path / "stage2.toml"
    cfg_path.write_text(
        """
[mfd]
schema_version = 2

[signal.s1]
can_id = 0x6F1
start_byte = 0
bit_length = 16
type = "U16"
byte_order = "big"
scale = 0.01
valid_min = 0.0
valid_max = 300.0
unit = "g/s"

[slot.auto_first]
signal = "s1"
title = "AUTO 34"
scale_min = 0.0
scale_max = 300.0

[slot.explicit_40]
content_id = 40
signal = "s1"
title = "EXP 40"
picker_title = "Explicit Forty"
scale_min = 0.0
scale_max = 300.0
digital_format = "dec1"
show_in_big_picker = false

[slot.auto_second]
signal = "s1"
title = "AUTO 35"
scale_min = 0.0
scale_max = 300.0

[custom_scenes]
custom_2 = ["none", "auto_first", "auto_second", "explicit_40", "none", "none", "none"]
""",
        encoding="utf-8",
    )
    comp = compile_mfd_config_toml(cfg_path)
    parsed = parse_mfdc(comp.binary)
    assert [es.content_id for es in parsed["ext_slots"]] == [34, 35, 40]
    by_id = {es.content_id: es for es in parsed["ext_slots"]}
    assert comp.string_map[by_id[40].picker_str_id] == b"Explicit Forty"
    assert by_id[40].slot_flags == 0x2  # small picker only
    assert parsed["dial_fmt"][34] == DIAL_FMT_INT
    assert parsed["dial_fmt"][40] == DIAL_FMT_DEC1
    pmap = dict(comp.ram_patches)
    assert pmap[0x0C821DFC + 0x1C + 1 * 4] == 34
    assert pmap[0x0C821DFC + 0x1C + 2 * 4] == 35
    assert pmap[0x0C821DFC + 0x1C + 3 * 4] == 40

    # Duplicate explicit content_id must fail
    dup_path = tmp_path / "dup.toml"
    dup_path.write_text(
        """
[mfd]
schema_version = 2
[signal.s1]
can_id = 0x6F1
bit_length = 8
[slot.a]
content_id = 34
signal = "s1"
[slot.b]
content_id = 34
signal = "s1"
""",
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match="Duplicate custom content_id"):
        compile_mfd_config_toml(dup_path)

    # 31 custom slots (> 30 max) must fail
    many_lines = [
        "[mfd]\nschema_version = 2\n[signal.s1]\ncan_id = 0x6F1\nbit_length = 8\n",
        *(f'[slot.c_{i}]\nsignal = "s1"\n' for i in range(31)),
    ]
    many_path = tmp_path / "many.toml"
    many_path.write_text("".join(many_lines), encoding="utf-8")
    with pytest.raises(MfdConfigError, match="exceeded maximum 30"):
        compile_mfd_config_toml(many_path)


def test_computed_and_lookup_compilation_and_cycle_rejection(tmp_path: Path) -> None:
    cfg = tmp_path / "comp.toml"
    cfg.write_text(
        """
[mfd]
schema_version = 2
strip_fuel_economy = true

[signal.a]
can_id = 0x6F3
start_byte = 0
bit_length = 16
type = "U16"
scale = 0.01
valid_min = 0.0
valid_max = 100.0

[signal.b]
can_id = 0x6F3
start_byte = 2
bit_length = 16
type = "U16"
scale = 0.01
valid_min = 0.0
valid_max = 100.0

[signal.lut_s]
can_id = 0x174
start_byte = 3
bit_length = 4
type = "U08"
byte_order = "little"
lookup = [0, 1, 2, 3]
lookup_default = 0
valid_min = 0.0
valid_max = 10.0

[computed.avg_ab]
op = "avg"
sources = ["a", "b"]
valid_min = 0.0
valid_max = 100.0

[slot.avg_slot]
signal = "avg_ab"
title = "AVG AB"
scale_min = 0.0
scale_max = 100.0
digital_format = "dec1"

[slot.water_temp]
signal = "lut_s"
""",
        encoding="utf-8",
    )
    comp = compile_mfd_config_toml(cfg)
    assert comp.flags & FLAG_STRIP_FUEL_ECO
    assert any(d.flags & DESC_FLAG_COMPUTED for d in comp.descriptors)
    assert any(d.flags & DESC_FLAG_NO_PUBLISH for d in comp.descriptors)
    assert any(d.flags & DESC_FLAG_LOOKUP_MAP for d in comp.descriptors)
    assert comp.str_pool[-1] == 0

    # Cyclic computed dependency must fail
    cyc = tmp_path / "cyc.toml"
    cyc.write_text(
        """
[mfd]
schema_version = 2
[computed.x]
op = "avg"
sources = ["y", "y"]
[computed.y]
op = "avg"
sources = ["x", "x"]
[slot.water_temp]
signal = "x"
""",
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match="Cyclic"):
        compile_mfd_config_toml(cyc)


def test_mfd_config_third_pass_audit_guards(tmp_path: Path) -> None:
    """Verify ext_slot.res SID bounds, compile-time (cid, view, slot_size), default accel/steering VMs, and v2 detector."""
    # 1. Default MFDC includes Accel Pedal (cid=9, CAP_DIAL) and Steering (cid=21, CAP_SPECIAL) view_metas
    compiled = compile_mfd_config_toml(ROOT / "configs" / "custom-mfd.toml")
    vm_by_cid = {vm.content_id: vm for vm in compiled.view_metas}
    assert 9 in vm_by_cid and vm_by_cid[9].capabilities == 0x01
    assert 21 in vm_by_cid and vm_by_cid[21].capabilities == 0x10

    # 2. parse_mfdc rejects OOB ext_slot.res[2..11] SID (> 0xC52A and != 0xFFFFFFFF)
    bad_es = bytearray(compiled.binary)
    es_off = struct.unpack_from("<I", bad_es, 0x34)[0]
    struct.pack_into("<I", bad_es, es_off + 0x58, 0x00100000)  # res[9] = title_sid OOB
    struct.pack_into("<I", bad_es, 0x0C, zlib.crc32(bad_es[0x10:]) & 0xFFFFFFFF)
    with pytest.raises(MfdConfigError, match="out of bounds"):
        parse_mfdc(bytes(bad_es))

    # 3. Compile-time [pages.*] rejects incompatible (cid, view, is_big) pairs
    bad_graph = tmp_path / "bad_graph.toml"
    bad_graph.write_text(
        '[mfd]\nschema_version = 2\ncatalog = "'
        + str(ROOT / "configs" / "signals-catalog.toml")
        + '"\n'
        '[slot.water_temp]\nsignal = "nissan.coolant_temp"\n'
        '[pages."2"]\nlayout = "6small"\nslots = ["water_temp:graph", "none", "none", "none", "none", "none"]\n',
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match="requires a Big slot"):
        compile_mfd_config_toml(bad_graph)

    bad_trq = tmp_path / "bad_trq.toml"
    bad_trq.write_text(
        '[mfd]\nschema_version = 2\ncatalog = "'
        + str(ROOT / "configs" / "signals-catalog.toml")
        + '"\n'
        '[slot.water_temp]\nsignal = "nissan.coolant_temp"\n'
        '[pages."1"]\nlayout = "big_2small"\nslots = ["water_temp:torque_bar", "none", "none"]\n',
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match="requires a Small slot"):
        compile_mfd_config_toml(bad_trq)

    bad_fr = tmp_path / "bad_fr.toml"
    bad_fr.write_text(
        '[mfd]\nschema_version = 2\ncatalog = "'
        + str(ROOT / "configs" / "signals-catalog.toml")
        + '"\n'
        '[slot.fr_torque]\nsignal = "jk08a.active_map"\n'
        '[pages."1"]\nlayout = "big_2small"\nslots = ["fr_torque:dial", "none", "none"]\n',
        encoding="utf-8",
    )
    with pytest.raises(MfdConfigError, match="does not support view"):
        compile_mfd_config_toml(bad_fr)

    # 4. detect_v2_multiplexed_6f0 must NOT misclassify a v3 0x6F0-only capture (seq8 has nibbles 11..15!)
    trc_v3 = tmp_path / "v3_only_6f0.trc"
    lines = [
        ";$FILEVERSION=1.1",
        ";$STARTTIME=0.0",
        *(
            f"  {seq + 1})  {seq * 20.0:.1f}  Rx  06F0  8  {seq:02X} 00 00 00 00 00 00 00"
            for seq in range(32)
        ),
    ]
    trc_v3.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert detect_v2_multiplexed_6f0(trc_v3) is False


def test_coolant_temp_rejects_open_circuit_zero_and_ff() -> None:
    compiled = compile_mfd_config_toml(ROOT / "configs" / "custom-mfd.toml")
    desc = next(d for d in compiled.descriptors if d.target_ext_id == 3)
    assert desc.valid_min == -39
    assert desc.valid_max == 200
    assert (
        evaluate_descriptor_fixed_point(desc, bytes([0x00, 0, 0, 0, 0, 0, 0, 0]))[0]
        is False
    )
    assert (
        evaluate_descriptor_fixed_point(desc, bytes([0xFF, 0, 0, 0, 0, 0, 0, 0]))[0]
        is False
    )
    assert evaluate_descriptor_fixed_point(
        desc, bytes([0x01, 0, 0, 0, 0, 0, 0, 0])
    ) == (True, -39)
    assert evaluate_descriptor_fixed_point(
        desc, bytes([0x82, 0, 0, 0, 0, 0, 0, 0])
    ) == (True, 90)

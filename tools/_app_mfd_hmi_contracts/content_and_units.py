"""Content slot, scale/unit table, and UI string verification for HMI contracts."""

from __future__ import annotations

import hashlib
import struct
from typing import Any

from tools._app_mfd_hmi_contracts.specs import (
    ACTIVE_RESOURCE_TABLE_VA,
    ACTIVE_SCALE_TABLE_VA,
    BASE_ADDRESS,
    CONTENT_SPECS,
    DEFAULT_SCENE_TABLE_VA,
    LIVE_DRAW_BRAF_BASE_VA,
    LIVE_DRAW_TABLE_VA,
    OVERRIDE_TABLE_VA,
    RETRIEVE_SWITCH_BASE_VA,
    UI_STRING_COUNT,
    UI_STRING_TABLE_VA,
    UNIT_UPDATER_SWITCH_VA,
    UNIT_UPDATER_VA,
    UPDATE_PERIOD_TABLE_VA,
    VARIANT_RESOURCE_TABLE_VA,
    VARIANT_SCALE_TABLE_VA,
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def u8(buf: bytes, va: int) -> int:
    return buf[va - BASE_ADDRESS]


def u16(buf: bytes, va: int) -> int:
    return struct.unpack_from("<H", buf, va - BASE_ADDRESS)[0]


def s16(buf: bytes, va: int) -> int:
    return struct.unpack_from("<h", buf, va - BASE_ADDRESS)[0]


def u32(buf: bytes, va: int) -> int:
    return struct.unpack_from("<I", buf, va - BASE_ADDRESS)[0]


def s32(buf: bytes, va: int) -> int:
    return struct.unpack_from("<i", buf, va - BASE_ADDRESS)[0]


def f32(buf: bytes, va: int) -> float:
    return struct.unpack_from("<f", buf, va - BASE_ADDRESS)[0]


def f64(buf: bytes, va: int) -> float:
    return struct.unpack_from("<d", buf, va - BASE_ADDRESS)[0]


def read_cstr_bytes(buf: bytes, va: int, limit: int = 128) -> bytes:
    off = va - BASE_ADDRESS
    end = buf.find(b"\x00", off, off + limit)
    if end == -1:
        end = off + limit
    return buf[off:end]


def parse_override_table(app: bytes) -> dict[int, dict[str, Any]]:
    overrides: dict[int, dict[str, Any]] = {}
    va = OVERRIDE_TABLE_VA
    while True:
        sid, ptr, enc = struct.unpack_from("<3I", app, va - BASE_ADDRESS)
        if sid == 0 and ptr == 0 and enc == 0:
            break
        raw = read_cstr_bytes(app, ptr)
        overrides[sid] = {
            "string_id": sid,
            "string_id_hex": f"0x{sid:04x}",
            "ptr_va": f"0x{ptr:08x}",
            "encoding_id": enc,
            "raw_hex": raw.hex(),
            "latin1": raw.decode("latin-1"),
        }
        va += 12
    return overrides


def resolve_ui_label(
    app: bytes, sid: int, overrides: dict[int, dict[str, Any]]
) -> dict[str, Any] | None:
    if sid == 0xFFFFFFFF:
        return None
    if sid in overrides:
        ov = overrides[sid]
        return {
            "string_id": sid,
            "string_id_hex": f"0x{sid:04x}",
            "source": "override_table_0x098d9230",
            "encoding_id": ov["encoding_id"],
            "text": ov["latin1"],
            "raw_hex": ov["raw_hex"],
        }
    if sid >= UI_STRING_COUNT:
        raise ValueError(f"string ID out of range: {sid:#x}")
    ptr = u32(app, UI_STRING_TABLE_VA + sid * 4)
    if ptr == 0:
        return {
            "string_id": sid,
            "string_id_hex": f"0x{sid:04x}",
            "source": "null_pointer",
            "encoding_id": None,
            "text": None,
            "raw_hex": "",
        }
    raw = read_cstr_bytes(app, ptr)
    return {
        "string_id": sid,
        "string_id_hex": f"0x{sid:04x}",
        "source": "ui_string_table_0x09fe6a60",
        "encoding_id": 2,
        "text": raw.decode("euc_jp"),
        "raw_hex": raw.hex(),
    }


def _find_draw_func_in_case(app: bytes, draw_case: int) -> int | None:
    for pc in range(draw_case, min(draw_case + 64, 0x091F01E0), 2):
        op = u16(app, pc)
        if (op & 0xF000) == 0xD000:
            ea = ((pc + 4) & ~3) + (op & 0xFF) * 4
            val = u32(app, ea)
            if 0x091F0400 <= val <= 0x091FFFFF:
                return val
        if op == 0x000B or (op & 0xF000) == 0xA000:
            break
    return None


def verify_content_slots(app: bytes) -> dict[str, Any]:
    periods: dict[int, int] = {}
    for i in range(33):
        cid = s32(app, UPDATE_PERIOD_TABLE_VA + i * 8)
        per = s16(app, UPDATE_PERIOD_TABLE_VA + i * 8 + 4)
        assert cid == i, f"period table slot {i} has unexpected cid {cid}"
        periods[cid] = per

    scenes: list[dict[str, Any]] = []
    scenes_by_content: dict[int, list[dict[str, int]]] = {}
    for i in range(11):
        va = DEFAULT_SCENE_TABLE_VA + i * 0x20
        scene_no = s32(app, va)
        palettes = [s32(app, va + 4 + j * 4) for j in range(7)]
        scenes.append({"scene_no": scene_no, "internal_ids": palettes})
        for pal_idx, cid in enumerate(palettes):
            scenes_by_content.setdefault(cid, []).append(
                {"scene_no": scene_no, "palette_index": pal_idx}
            )

    slots: list[dict[str, Any]] = []
    type_counts: dict[str, int] = {}
    for spec in CONTENT_SPECS:
        cid = spec["internal_id"]
        ret_disp = u16(app, RETRIEVE_SWITCH_BASE_VA + (cid - 2) * 2)
        ret_target = RETRIEVE_SWITCH_BASE_VA + ret_disp
        draw_disp = u16(app, LIVE_DRAW_TABLE_VA + cid * 2)
        draw_case = LIVE_DRAW_BRAF_BASE_VA + draw_disp

        expected_draw = spec["draw_func"]
        found_draw = _find_draw_func_in_case(app, draw_case)
        if found_draw != expected_draw:
            raise ValueError(
                f"internal {cid}: expected draw_func {expected_draw}, found {found_draw} at case {draw_case:#x}"
            )

        itype = spec["input_value_type"]
        type_counts[itype] = type_counts.get(itype, 0) + 1
        slots.append(
            {
                "internal_id": cid,
                "external_id": cid + 1,
                "name": spec["name"],
                "retrieve_case_va": f"0x{ret_target:08x}",
                "live_draw_case_va": f"0x{draw_case:08x}",
                "draw_func_va": f"0x{expected_draw:08x}"
                if expected_draw is not None
                else None,
                "update_period_div": periods[cid],
                "default_placements": scenes_by_content.get(cid, []),
                "input_value_type": itype,
                "getval_requests": spec["getval_requests"],
                "vcan_formula": spec["vcan_formula"],
            }
        )

    accel_factor = f64(app, 0x091E4F30)
    steering_scale = f32(app, 0x091E4EE0)
    km_per_mile = f64(app, 0x091E8EF0)
    fuel_l100_const = f32(app, 0x091E8F98)
    assert abs(accel_factor - 1.03) < 1e-12, f"unexpected accel factor: {accel_factor}"
    assert steering_scale == 10.0, f"unexpected steering scale: {steering_scale}"
    assert abs(km_per_mile - 1.609344) < 1e-12, f"unexpected km_per_mile: {km_per_mile}"
    assert fuel_l100_const == 100.0, f"unexpected fuel L/100km const: {fuel_l100_const}"

    long_g_bytes = u16(app, 0x091E4644)
    lat_g_bytes = u16(app, 0x091E47CA)
    abs_g_bytes = u16(app, 0x091E47C4)
    assert long_g_bytes == 0x348
    assert lat_g_bytes == 0x1DC
    assert abs_g_bytes == 0x348

    ticks_per_hour = u32(app, 0x091E5590)
    assert ticks_per_hour == 360000

    return {
        "slot_count": len(slots),
        "input_value_type_counts": type_counts,
        "input_value_safety_note": (
            "Only 10 slots accept plain scalar int32 values in value0 (ext 3..8, 10, 11, 14, 23), "
            "plus 2 single-word packed u32 slots (ext 12 Fuel/Range, ext 22 Steering+Speed) and "
            "2 packed value0/value1 pair slots (ext 9 Speed, ext 21 Gear). All 5 G-force slots "
            "(ext 16..20, internal 15..19) dereference value0 directly as float32* (210 or 119 elements) "
            "in their renderers; writing a plain integer to value0 in Input Value mode causes an "
            "invalid pointer dereference on SH-4."
        ),
        "verified_constants": {
            "accel_pedal_multiplier_va": "0x091e4f30",
            "accel_pedal_multiplier": accel_factor,
            "steering_angle_decideg_scale_va": "0x091e4ee0",
            "steering_angle_decideg_scale": steering_scale,
            "km_per_mile_va": "0x091e8ef0",
            "km_per_mile": km_per_mile,
            "fuel_l100km_numerator_va": "0x091e8f98",
            "fuel_l100km_numerator": fuel_l100_const,
            "g_force_long_abs_buffer_bytes": long_g_bytes,
            "g_force_long_abs_samples": long_g_bytes // 4,
            "g_force_lat_buffer_bytes": lat_g_bytes,
            "g_force_lat_samples": lat_g_bytes // 4,
            "stopwatch_ticks_per_hour": ticks_per_hour,
            "stopwatch_cap_bytes": [9, 59, 59, 99],
        },
        "default_scenes": scenes,
        "slots": slots,
    }


def _read_resource_tables(
    app: bytes,
    overrides: dict[int, dict[str, Any]],
    unit_names: dict[int, str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    active_resources: list[dict[str, Any]] = []
    for i in range(10):
        va = ACTIVE_RESOURCE_TABLE_VA + i * 0x30
        cid = u32(app, va)
        sub = u32(app, va + 4)
        ids = [u32(app, va + 8 + j * 4) for j in range(10)]
        ticks = [
            resolve_ui_label(app, x, overrides) for x in ids[:7] if x != 0xFFFFFFFF
        ]
        active_resources.append(
            {
                "index": i,
                "internal_id": cid,
                "layout_subtype": sub,
                "tick_labels": [t["text"] for t in ticks if t is not None],
                "title": resolve_ui_label(app, ids[7], overrides),
                "unit_label": resolve_ui_label(app, ids[8], overrides),
            }
        )

    variant_resources: list[dict[str, Any]] = []
    idx = 0
    while True:
        va = VARIANT_RESOURCE_TABLE_VA + idx * 0x34
        u_int = u32(app, va)
        if u_int == 0x21:
            break
        cid = u32(app, va + 4)
        sub = u32(app, va + 8)
        ids = [u32(app, va + 12 + j * 4) for j in range(10)]
        ticks = [
            resolve_ui_label(app, x, overrides) for x in ids[:7] if x != 0xFFFFFFFF
        ]
        variant_resources.append(
            {
                "index": idx,
                "unit_code": u_int,
                "unit_name": unit_names[u_int],
                "internal_id": cid,
                "layout_subtype": sub,
                "tick_labels": [t["text"] for t in ticks if t is not None],
                "title": resolve_ui_label(app, ids[7], overrides),
                "unit_label": resolve_ui_label(app, ids[8], overrides),
            }
        )
        idx += 1
    assert len(variant_resources) == 14
    return active_resources, variant_resources


def verify_scales_and_units(app: bytes) -> dict[str, Any]:
    overrides = parse_override_table(app)
    assert 0x32FD in overrides
    assert overrides[0x32FD]["latin1"] == "kgf/cm\xb2"

    active_scales: list[dict[str, Any]] = []
    for i in range(33):
        va = ACTIVE_SCALE_TABLE_VA + i * 36
        vals = [f32(app, va + j * 4) for j in range(9)]
        if any(v != 0.0 for v in vals[1:]):
            active_scales.append(
                {
                    "slot_index": i,
                    "internal_id": int(vals[0]),
                    "scale_min": vals[1],
                    "scale_max": vals[2],
                    "zone_a_min": vals[3],
                    "zone_a_max": vals[4],
                    "zone_b_min": vals[5],
                    "zone_b_max": vals[6],
                    "clip_min": vals[7],
                    "clip_max": vals[8],
                }
            )

    unit_names = {
        0: "PSI",
        1: "KPA",
        2: "BAR",
        3: "KGF",
        16: "IMPERIAL_F",
        32: "METRIC_C",
    }
    variant_scales: list[dict[str, Any]] = []
    idx = 0
    while True:
        va = VARIANT_SCALE_TABLE_VA + idx * 0x28
        u_val = f32(app, va)
        if u_val == 33.0:
            break
        vals = [f32(app, va + 4 + j * 4) for j in range(9)]
        u_int = int(u_val)
        variant_scales.append(
            {
                "index": idx,
                "unit_code": u_int,
                "unit_name": unit_names[u_int],
                "internal_id": int(vals[0]),
                "scale_min": vals[1],
                "scale_max": vals[2],
                "zone_a_min": vals[3],
                "zone_a_max": vals[4],
                "zone_b_min": vals[5],
                "zone_b_max": vals[6],
                "clip_min": vals[7],
                "clip_max": vals[8],
            }
        )
        idx += 1
    assert len(variant_scales) == 14

    active_resources, variant_resources = _read_resource_tables(
        app, overrides, unit_names
    )

    sw_bytes = list(
        app[
            UNIT_UPDATER_SWITCH_VA - BASE_ADDRESS : UNIT_UPDATER_SWITCH_VA
            - BASE_ADDRESS
            + 6
        ]
    )
    assert sw_bytes == [0x3A, 0x3A, 0x06, 0x3A, 0x3A, 0x06], (
        f"unexpected unit updater table: {sw_bytes}"
    )
    updated_cids = [idx + 2 for idx, b in enumerate(sw_bytes) if b == 0x06]
    assert updated_cids == [4, 7]

    assert u16(app, 0x091E8E98) == 0x000B or u16(app, 0x091E8E9A) == 0x000B

    return {
        "unit_updater_va": f"0x{UNIT_UPDATER_VA:08x}",
        "unit_updater_caller_pool_va": "0x091e2ff0",
        "unit_updater_switch_bytes": sw_bytes,
        "unit_updater_active_internal_ids": updated_cids,
        "temperature_conversion_identity_va": "0x091e8e8c",
        "pressure_modes": {
            "0": {
                "name": "PSI",
                "unit_string_id": "0x3ec3",
                "unit_text": "psi",
                "oil_scale": [0.0, 120.0],
                "boost_scale": [-1500.0, 2000.0],
            },
            "1": {
                "name": "KPA",
                "unit_string_id": "0x206d",
                "unit_text": "x100kPa",
                "oil_scale": [0.0, 800.0],
                "boost_scale": [-10000.0, 15000.0],
            },
            "2": {
                "name": "BAR",
                "unit_string_id": "0x32fe",
                "unit_text": "bar",
                "oil_scale": [0.0, 800.0],
                "boost_scale": [-10000.0, 15000.0],
            },
            "3": {
                "name": "KGF",
                "unit_string_id": "0x32fd",
                "unit_text": "kgf/cm\xb2",
                "oil_scale": [0.0, 800.0],
                "boost_scale": [-10000.0, 15000.0],
            },
        },
        "override_table_0x098d9230": list(overrides.values()),
        "active_scales_count": len(active_scales),
        "active_scales": active_scales,
        "variant_scales": variant_scales,
        "active_resources": active_resources,
        "variant_resources": variant_resources,
    }

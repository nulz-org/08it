"""Presentation patches (graph axes, dials, special widgets) and Phase B view metadata."""

from __future__ import annotations

import math
from typing import TYPE_CHECKING, cast

from tools._mfd_config.constants import (
    ACTIVE_RESOURCES_BASE_VA,
    ACTIVE_SCALES_BASE_VA,
    CAP_DIAL,
    CAP_ECO_BAR,
    CAP_GRAPH,
    CAP_NUMERIC,
    CAP_SPECIAL,
    CAP_TORQUE_BAR,
    DIAL_FMT_DEC2,
    DIAL_FMT_GEAR,
    DIAL_FMT_INT,
    DIAL_FMT_MULTIPLIER,
    DIAL_FMT_NONE,
    DIAL_FMT_SIGNED_INT,
    DIAL_FMT_SPEED,
    DIAL_FMT_STOCK_DEFAULT,
    EXT_SLOT_FLAG_BIG_PICKER,
    EXT_SLOT_FLAG_SMALL_PICKER,
    FLAG_STRIP_FUEL_ECO,
    SLOT_KIND_GFORCE_RING_F32,
    VM_FLAG_GRAPH_F32_PTR,
    VM_FLAG_SPEED_CENTI,
    VM_FLAG_WARN_HIGH,
    VM_FLAG_WARN_LOW,
)
from tools._mfd_config.spec_parser import TomlMap, _float_val, _int_val
from tools._mfd_config.tables import (
    ACTIVE_RESOURCE_INDEX_BY_INTERNAL,
    BIG_BIPOLAR_GRAPH_AXIS_VAS,
    BIG_UNIPOLAR_GRAPH_AXIS_VAS,
    BIPOLAR_GRAPH_AXIS_VAS,
    SPECIAL_CANVAS_TITLE_VAS,
    SPEED_UNIT_VA,
    TICK_INDEX_PATTERNS,
    TORQUE_LEFT_LABEL_VA,
    TORQUE_RIGHT_LABEL_VA,
    UNIPOLAR_GRAPH_AXIS_VAS,
    SlotMetadata,
)
from tools._mfd_config.types import (
    CompiledExtSlot,
    CompiledViewMeta,
    MfdConfigError,
    f32_to_u32,
)

if TYPE_CHECKING:
    from tools._mfd_config.slot_compiler import EffSignal, SlotCompileContext


def _fmt_axis(val: float) -> str:
    r_int = round(val)
    if abs(val - r_int) < 0.05:
        return str(r_int)
    return f"{val:.1f}"


def _patch_unipolar_graph_ticks(
    ctx: SlotCompileContext,
    meta: SlotMetadata,
    gticks: list[object],
    g_min: float,
    g_max: float,
) -> None:
    if len(gticks) not in (2, 3):
        raise MfdConfigError(
            f"Slot {meta.name}: unipolar graph_ticks expects 2 or 3 labels"
        )
    g_zoom_factors = (0.5 / 1.5, 1.0 / 1.5, 1.0)
    lo_sid = ctx.str_alloc.intern(str(gticks[0]))
    hi_full_sid = ctx.str_alloc.intern(str(gticks[-1]))
    span = g_max - g_min
    for z_idx, (va_lo, va_hi) in enumerate(UNIPOLAR_GRAPH_AXIS_VAS[meta.internal_id]):
        hi_sid = (
            hi_full_sid
            if z_idx == 2
            else ctx.str_alloc.intern(_fmt_axis(g_min + span * g_zoom_factors[z_idx]))
        )
        ctx.add_patch(va_lo, lo_sid)
        ctx.add_patch(va_hi, hi_sid)
    for va_big, g_pos in BIG_UNIPOLAR_GRAPH_AXIS_VAS.get(meta.internal_id, ()):
        if g_pos == 0.0:
            ctx.add_patch(va_big, lo_sid)
        elif g_pos == 1.5:
            ctx.add_patch(va_big, hi_full_sid)
        else:
            ctx.add_patch(
                va_big,
                ctx.str_alloc.intern(_fmt_axis(g_min + span * (g_pos / 1.5))),
            )


def _patch_bipolar_graph_ticks(
    ctx: SlotCompileContext,
    meta: SlotMetadata,
    gticks: list[object],
    g_min: float,
    g_max: float,
) -> None:
    if len(gticks) != 3:
        raise MfdConfigError(
            f"Slot {meta.name}: bipolar graph_ticks expects 3 labels [low, mid, high]"
        )
    g_zoom_factors = (0.5 / 1.5, 1.0 / 1.5, 1.0)
    mid_val = 0.5 * (g_min + g_max)
    half_span = 0.5 * (g_max - g_min)
    lo_full_sid = ctx.str_alloc.intern(str(gticks[0]))
    mid_sid = ctx.str_alloc.intern(str(gticks[1]))
    hi_full_sid = ctx.str_alloc.intern(str(gticks[2]))
    for z_idx, (va_mid, va_neg, va_pos) in enumerate(
        BIPOLAR_GRAPH_AXIS_VAS[meta.internal_id]
    ):
        if z_idx == 2:
            lo_sid, hi_sid = lo_full_sid, hi_full_sid
        else:
            lo_sid = ctx.str_alloc.intern(
                _fmt_axis(mid_val - half_span * g_zoom_factors[z_idx])
            )
            hi_sid = ctx.str_alloc.intern(
                _fmt_axis(mid_val + half_span * g_zoom_factors[z_idx])
            )
        ctx.add_patch(va_mid, mid_sid)
        ctx.add_patch(va_neg, lo_sid)
        ctx.add_patch(va_pos, hi_sid)
    for va_big, g_pos in BIG_BIPOLAR_GRAPH_AXIS_VAS.get(meta.internal_id, ()):
        if g_pos == 0.0:
            ctx.add_patch(va_big, mid_sid)
        elif g_pos == -1.5:
            ctx.add_patch(va_big, lo_full_sid)
        elif g_pos == 1.5:
            ctx.add_patch(va_big, hi_full_sid)
        else:
            ctx.add_patch(
                va_big,
                ctx.str_alloc.intern(_fmt_axis(mid_val + half_span * (g_pos / 1.5))),
            )


def patch_graph_ticks(
    ctx: SlotCompileContext,
    meta: SlotMetadata,
    gticks: list[object],
    g_bounds: tuple[float, float],
) -> None:
    g_min, g_max = g_bounds
    if meta.internal_id in UNIPOLAR_GRAPH_AXIS_VAS:
        _patch_unipolar_graph_ticks(ctx, meta, gticks, g_min, g_max)
    elif meta.internal_id in BIPOLAR_GRAPH_AXIS_VAS:
        _patch_bipolar_graph_ticks(ctx, meta, gticks, g_min, g_max)


def _compute_dial_scales(
    meta: SlotMetadata, cfg: TomlMap, sig: EffSignal, mult: float
) -> tuple[float, float, float, float, float, float]:
    scale_min = _float_val(cfg.get("scale_min", sig.valid_min)) * mult
    scale_max = _float_val(cfg.get("scale_max", sig.valid_max)) * mult
    if scale_max <= scale_min:
        raise MfdConfigError(f"Slot {meta.name}: scale_max must exceed scale_min")
    warn_low = _float_val(cfg["warn_low"]) * mult if "warn_low" in cfg else scale_min
    warn_high = _float_val(cfg["warn_high"]) * mult if "warn_high" in cfg else scale_max
    clip_min = float(math.floor(_float_val(cfg.get("clip_min", sig.valid_min)) * mult))
    clip_max = float(math.ceil(_float_val(cfg.get("clip_max", sig.valid_max)) * mult))
    if clip_max < clip_min:
        raise MfdConfigError(f"Slot {meta.name}: clip_max must be >= clip_min")
    return scale_min, scale_max, warn_low, warn_high, clip_min, clip_max


def compile_ext_dial_slot(
    ctx: SlotCompileContext,
    meta: SlotMetadata,
    cfg: TomlMap,
    sig: EffSignal,
    fmt_and_title: tuple[int, float, int | None],
) -> None:
    fmt_code, mult, title_sid = fmt_and_title
    if fmt_code == DIAL_FMT_STOCK_DEFAULT:
        ctx.dial_fmt[meta.internal_id] = DIAL_FMT_INT
    scale_min, scale_max, warn_low, warn_high, clip_min, clip_max = (
        _compute_dial_scales(meta, cfg, sig, mult)
    )
    scale_tuple = (
        float(meta.internal_id),
        scale_min,
        scale_max,
        warn_low,
        warn_high,
        warn_low,
        warn_high,
        clip_min,
        clip_max,
    )
    sub = _int_val(cfg.get("layout_subtype", 0))
    if not (0 <= sub <= 5):
        raise MfdConfigError(f"Slot {meta.name}: layout_subtype must be 0..5")
    ticks_raw = cfg.get("ticks")
    if ticks_raw is None:
        lo_u = _float_val(cfg.get("scale_min", sig.valid_min))
        hi_u = _float_val(cfg.get("scale_max", sig.valid_max))
        ticks = [f"{lo_u + (hi_u - lo_u) * k / 4.0:g}" for k in range(5)]
    else:
        ticks = [str(t) for t in cast("list[object]", ticks_raw)]
    if len(ticks) not in TICK_INDEX_PATTERNS:
        raise MfdConfigError(
            f"Slot {meta.name}: ticks must have 2..7 entries, got {len(ticks)}"
        )
    tick_words = [0xFFFFFFFF] * 7
    for pos_idx, label in zip(TICK_INDEX_PATTERNS[len(ticks)], ticks, strict=True):
        tick_words[pos_idx] = ctx.str_alloc.intern(label)
    ext_title_sid = (
        title_sid
        if title_sid is not None
        else ctx.str_alloc.intern(meta.name.upper()[:16])
    )
    unit_val = str(cfg.get("unit", sig.unit))
    unit_sid = ctx.str_alloc.intern(unit_val) if unit_val else 0xFFFFFFFF
    unit2_val = str(cfg.get("unit2", ""))
    unit2_sid = ctx.str_alloc.intern(unit2_val) if unit2_val else 0xFFFFFFFF
    picker_str = cfg.get("picker_title") or cfg.get("picker_desc")
    picker_sid = ctx.str_alloc.intern(str(picker_str)) if picker_str else ext_title_sid
    short_str = cfg.get("short_title")
    short_sid = ctx.str_alloc.intern(str(short_str)) if short_str else picker_sid
    sflags = 0
    if bool(cfg.get("show_in_big_picker", True)):
        sflags |= EXT_SLOT_FLAG_BIG_PICKER
    if bool(cfg.get("show_in_small_picker", True)):
        sflags |= EXT_SLOT_FLAG_SMALL_PICKER
    ctx.ext_slots.append(
        CompiledExtSlot(
            name=meta.name,
            content_id=meta.internal_id,
            picker_str_id=picker_sid,
            short_str_id=short_sid,
            slot_flags=sflags,
            scale=scale_tuple,
            res=(
                meta.internal_id,
                sub,
                *tick_words,
                ext_title_sid,
                unit_sid,
                unit2_sid,
            ),
        )
    )


def _intern_tick_words(
    ctx: SlotCompileContext, slot_name: str, ticks: list[str]
) -> list[int]:
    if len(ticks) not in TICK_INDEX_PATTERNS:
        raise MfdConfigError(
            f"Slot {slot_name}: ticks must have 2..7 entries, got {len(ticks)}"
        )
    tick_words = [0xFFFFFFFF] * 7
    for pos_idx, label in zip(TICK_INDEX_PATTERNS[len(ticks)], ticks, strict=True):
        tick_words[pos_idx] = ctx.str_alloc.intern(label)
    return tick_words


def _patch_stock_dial_resources(
    ctx: SlotCompileContext,
    meta: SlotMetadata,
    cfg: TomlMap,
    title_sid: int | None,
) -> None:
    if meta.internal_id not in ACTIVE_RESOURCE_INDEX_BY_INTERNAL:
        return
    res_idx = ACTIVE_RESOURCE_INDEX_BY_INTERNAL[meta.internal_id]
    res_va = ACTIVE_RESOURCES_BASE_VA + res_idx * 0x30
    res_updates: dict[int, int] = {}
    if "layout_subtype" in cfg:
        sub = _int_val(cfg["layout_subtype"])
        if not (0 <= sub <= 5):
            raise MfdConfigError(f"Slot {meta.name}: layout_subtype must be 0..5")
        res_updates[1] = sub
    if "ticks" in cfg:
        ticks = [str(t) for t in cast("list[object]", cfg["ticks"])]
        for ti, tw in enumerate(_intern_tick_words(ctx, meta.name, ticks)):
            res_updates[2 + ti] = tw
    if title_sid is not None:
        res_updates[9] = title_sid
    if "unit" in cfg:
        unit_val = str(cfg["unit"])
        res_updates[10] = ctx.str_alloc.intern(unit_val) if unit_val else 0xFFFFFFFF
        res_updates[11] = 0xFFFFFFFF
    for field_idx, word in res_updates.items():
        ctx.add_patch(res_va + field_idx * 4, word)


def compile_stock_dial_slot(
    ctx: SlotCompileContext,
    meta: SlotMetadata,
    cfg: TomlMap,
    sig: EffSignal,
    mult_and_title: tuple[float, int | None],
) -> None:
    mult, title_sid = mult_and_title
    has_custom_scale = mult != 1.0 or any(
        k in cfg
        for k in (
            "scale_min",
            "scale_max",
            "warn_low",
            "warn_high",
            "clip_min",
            "clip_max",
        )
    )
    if has_custom_scale:
        scale_min, scale_max, warn_low, warn_high, clip_min, clip_max = (
            _compute_dial_scales(meta, cfg, sig, mult)
        )
        scale_words = [
            f32_to_u32(scale_min),
            f32_to_u32(scale_max),
            f32_to_u32(warn_low),
            f32_to_u32(warn_high),
            f32_to_u32(warn_low),
            f32_to_u32(warn_high),
            f32_to_u32(clip_min),
            f32_to_u32(clip_max),
        ]
        active_scale_va = ACTIVE_SCALES_BASE_VA + meta.internal_id * 0x24 + 4
        for wi, word in enumerate(scale_words):
            ctx.add_patch(active_scale_va + wi * 4, word)
    _patch_stock_dial_resources(ctx, meta, cfg, title_sid)


def compile_special_slot(
    ctx: SlotCompileContext,
    meta: SlotMetadata,
    cfg: TomlMap,
    sig: EffSignal,
    title_sid: int | None,
) -> None:
    if title_sid is not None and meta.internal_id in SPECIAL_CANVAS_TITLE_VAS:
        for va in SPECIAL_CANVAS_TITLE_VAS[meta.internal_id]:
            ctx.add_patch(va, title_sid)
    if meta.ext_id == 9 and "unit" in cfg:
        ctx.add_patch(SPEED_UNIT_VA, ctx.str_alloc.intern(str(cfg["unit"])))
    if meta.ext_id == 11:
        if "left_label" in cfg:
            ctx.add_patch(
                TORQUE_LEFT_LABEL_VA, ctx.str_alloc.intern(str(cfg["left_label"]))
            )
        if "right_label" in cfg:
            ctx.add_patch(
                TORQUE_RIGHT_LABEL_VA, ctx.str_alloc.intern(str(cfg["right_label"]))
            )
    if meta.internal_id == 8 and "scale_min" in cfg and "scale_max" in cfg:
        s_min = _float_val(cfg["scale_min"])
        s_max = _float_val(cfg["scale_max"])
        w_lo = _float_val(cfg["warn_low"]) if "warn_low" in cfg else s_min
        w_hi = _float_val(cfg["warn_high"]) if "warn_high" in cfg else s_max
        ticks_raw = cfg.get("ticks")
        if ticks_raw is None:
            ticks = [f"{s_min + (s_max - s_min) * k / 4.0:g}" for k in range(5)]
        else:
            ticks = [str(t) for t in cast("list[object]", ticks_raw)]
        tick_words = [0xFFFFFFFF] * 7
        for pos_idx, label in zip(TICK_INDEX_PATTERNS[len(ticks)], ticks, strict=True):
            tick_words[pos_idx] = ctx.str_alloc.intern(label)
        d_title_sid = ctx.str_alloc.intern(str(cfg.get("title", meta.name.upper())))
        d_unit = str(cfg.get("unit", sig.unit))
        d_unit_sid = ctx.str_alloc.intern(d_unit) if d_unit else 0xFFFFFFFF
        ctx.ext_slots.append(
            CompiledExtSlot(
                name=meta.name,
                content_id=meta.internal_id,
                picker_str_id=d_title_sid,
                short_str_id=d_title_sid,
                slot_flags=0,
                scale=(
                    float(meta.internal_id),
                    s_min,
                    s_max,
                    w_lo,
                    w_hi,
                    w_lo,
                    w_hi,
                    s_min,
                    s_max,
                ),
                res=(
                    meta.internal_id,
                    _int_val(cfg.get("layout_subtype", 0)),
                    *tick_words,
                    d_title_sid,
                    d_unit_sid,
                    0xFFFFFFFF,
                ),
            )
        )


def _resolve_view_meta_params(
    ctx: SlotCompileContext, meta: SlotMetadata, cfg: TomlMap, sig: EffSignal
) -> tuple[int, int, int, float, float, float, int, int]:
    vm_flags = 0
    vm_fmt = ctx.dial_fmt[meta.internal_id]
    if meta.slot_kind == SLOT_KIND_GFORCE_RING_F32:
        vm_flags |= VM_FLAG_GRAPH_F32_PTR
        vm_fmt = DIAL_FMT_DEC2
        vm_mult = 100.0
        lo_disp = _float_val(cfg.get("graph_min", -1.5 if meta.graph_bipolar else 0.0))
        hi_disp = _float_val(cfg.get("graph_max", 1.5))
        vm_min, vm_max = round(lo_disp * vm_mult), round(hi_disp * vm_mult)
        vm_caps = CAP_NUMERIC | CAP_ECO_BAR | CAP_GRAPH | CAP_SPECIAL | CAP_TORQUE_BAR
    elif meta.internal_id == 8:
        vm_flags |= VM_FLAG_SPEED_CENTI
        vm_fmt = DIAL_FMT_SPEED
        ctx.dial_fmt[meta.internal_id] = DIAL_FMT_SPEED
        vm_mult = 1.0
        lo_disp = _float_val(cfg.get("scale_min", 0.0))
        hi_disp = _float_val(cfg.get("scale_max", 300.0))
        vm_min, vm_max = round(lo_disp), round(hi_disp)
        vm_caps = CAP_NUMERIC | CAP_ECO_BAR | CAP_GRAPH | CAP_SPECIAL | CAP_TORQUE_BAR
        if "scale_min" in cfg and "scale_max" in cfg:
            vm_caps |= CAP_DIAL
    elif meta.internal_id == 20:
        vm_fmt = DIAL_FMT_GEAR
        ctx.dial_fmt[meta.internal_id] = DIAL_FMT_GEAR
        vm_mult, lo_disp, hi_disp, vm_min, vm_max = 1.0, 0.0, 9.0, 0, 9
        vm_caps = CAP_NUMERIC | CAP_SPECIAL
    elif meta.internal_id == 21:
        vm_fmt = DIAL_FMT_SIGNED_INT
        vm_mult = 1.0
        lo_disp = _float_val(cfg.get("scale_min", -540.0))
        hi_disp = _float_val(cfg.get("scale_max", 540.0))
        vm_min, vm_max = round(lo_disp), round(hi_disp)
        vm_caps = CAP_NUMERIC | CAP_ECO_BAR | CAP_GRAPH | CAP_SPECIAL | CAP_TORQUE_BAR
    elif meta.internal_id == 10:
        vm_fmt, vm_mult, lo_disp, hi_disp, vm_min, vm_max = (
            DIAL_FMT_INT,
            1.0,
            0.0,
            50.0,
            0,
            50,
        )
        vm_caps = CAP_SPECIAL
    else:
        if vm_fmt in (DIAL_FMT_STOCK_DEFAULT, DIAL_FMT_NONE):
            vm_fmt = DIAL_FMT_INT
        vm_mult = DIAL_FMT_MULTIPLIER.get(vm_fmt, 1.0)
        lo_disp = _float_val(cfg.get("scale_min", cfg.get("bar_min", sig.valid_min)))
        hi_disp = _float_val(cfg.get("scale_max", cfg.get("bar_max", sig.valid_max)))
        vm_min, vm_max = round(lo_disp * vm_mult), round(hi_disp * vm_mult)
        vm_caps = CAP_DIAL | CAP_NUMERIC | CAP_ECO_BAR | CAP_GRAPH | CAP_TORQUE_BAR
    if vm_max <= vm_min:
        vm_max = vm_min + 1
    return vm_flags, vm_fmt, vm_caps, vm_mult, lo_disp, hi_disp, vm_min, vm_max


def append_view_meta(
    ctx: SlotCompileContext, meta: SlotMetadata, cfg: TomlMap, sig: EffSignal
) -> None:
    if (ctx.flags & FLAG_STRIP_FUEL_ECO) and meta.internal_id in (11, 13, 14, 23):
        return
    vm_flags, vm_fmt, vm_caps, vm_mult, lo_disp, hi_disp, vm_min, vm_max = (
        _resolve_view_meta_params(ctx, meta, cfg, sig)
    )
    if "warn_low" in cfg:
        vm_flags |= VM_FLAG_WARN_LOW
        vm_wlo = round(_float_val(cfg["warn_low"]) * vm_mult)
    else:
        vm_wlo = -0x7FFFFFFF
    if "warn_high" in cfg:
        vm_flags |= VM_FLAG_WARN_HIGH
        vm_whi = round(_float_val(cfg["warn_high"]) * vm_mult)
    else:
        vm_whi = 0x7FFFFFFF

    vm_title = str(cfg.get("title", meta.name.replace("_", " ").upper()[:16]))
    vm_unit = str(cfg.get("unit", sig.unit))
    vm_picker = str(cfg.get("picker_title") or cfg.get("picker_desc") or vm_title)
    ticks_cfg = cfg.get("ticks")
    if isinstance(ticks_cfg, list) and len(ticks_cfg) >= 2:
        min_lbl, mid_lbl, max_lbl = (
            str(ticks_cfg[0]),
            str(ticks_cfg[len(ticks_cfg) // 2]),
            str(ticks_cfg[-1]),
        )
    elif "left_label" in cfg or "right_label" in cfg:
        min_lbl = str(cfg.get("left_label", f"{lo_disp:g}"))
        mid_lbl = f"{(lo_disp + hi_disp) / 2.0:g}"
        max_lbl = str(cfg.get("right_label", f"{hi_disp:g}"))
    else:
        min_lbl = f"{lo_disp:g}"
        mid_lbl = f"{(lo_disp + hi_disp) / 2.0:g}"
        max_lbl = f"{hi_disp:g}"

    ctx.view_metas.append(
        CompiledViewMeta(
            name=meta.name,
            content_id=meta.internal_id,
            fmt=vm_fmt,
            capabilities=vm_caps,
            flags=vm_flags,
            title_sid=ctx.str_alloc.intern(vm_title),
            unit_sid=ctx.str_alloc.intern(vm_unit) if vm_unit else 0,
            min_val=vm_min,
            max_val=vm_max,
            warn_low=vm_wlo,
            warn_high=vm_whi,
            picker_sid=ctx.str_alloc.intern(vm_picker),
            min_sid=ctx.str_alloc.intern(min_lbl),
            mid_sid=ctx.str_alloc.intern(mid_lbl),
            max_sid=ctx.str_alloc.intern(max_lbl),
        )
    )


def append_default_native_view_metas(ctx: SlotCompileContext) -> None:
    vm_cids_present = {vm.content_id for vm in ctx.view_metas}
    if 9 not in vm_cids_present:
        ctx.view_metas.append(
            CompiledViewMeta(
                name="accel",
                content_id=9,
                fmt=DIAL_FMT_INT,
                capabilities=CAP_DIAL,
                flags=0,
                title_sid=ctx.str_alloc.intern("ACCEL"),
                unit_sid=ctx.str_alloc.intern("%"),
                min_val=0,
                max_val=100,
                warn_low=-0x7FFFFFFF,
                warn_high=0x7FFFFFFF,
                picker_sid=ctx.str_alloc.intern("Accel Pedal"),
                min_sid=ctx.str_alloc.intern("0"),
                mid_sid=ctx.str_alloc.intern("50"),
                max_sid=ctx.str_alloc.intern("100"),
            )
        )
    if 21 not in vm_cids_present:
        ctx.view_metas.append(
            CompiledViewMeta(
                name="steering",
                content_id=21,
                fmt=DIAL_FMT_SIGNED_INT,
                capabilities=CAP_SPECIAL,
                flags=0,
                title_sid=ctx.str_alloc.intern("STEERING"),
                unit_sid=ctx.str_alloc.intern("deg"),
                min_val=-540,
                max_val=540,
                warn_low=-0x7FFFFFFF,
                warn_high=0x7FFFFFFF,
                picker_sid=ctx.str_alloc.intern("Steering"),
                min_sid=ctx.str_alloc.intern("-540"),
                mid_sid=ctx.str_alloc.intern("0"),
                max_sid=ctx.str_alloc.intern("540"),
            )
        )

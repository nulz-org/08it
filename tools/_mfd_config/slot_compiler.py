"""Slot descriptor and intermediate computed-DAG compiler."""

from __future__ import annotations

from dataclasses import dataclass, field
import math

from tools._mfd_config.constants import (
    BIG_PICKER_TABLE_VA,
    COMP_OP_BIT_OR,
    COMP_OP_DV_DT,
    COMP_OP_FALLBACK_OR,
    DESC_FLAG_BIG_ENDIAN,
    DESC_FLAG_COMPUTED,
    DESC_FLAG_INVALID_HOLD,
    DESC_FLAG_LOOKUP_MAP,
    DESC_FLAG_NO_PUBLISH,
    DESC_FLAG_SIGNED,
    DESC_FLAG_TIMEOUT_DISABLE,
    DIAL_FMT_INT,
    DIAL_FMT_MULTIPLIER,
    DIAL_FMT_NAMES,
    DIAL_FMT_STOCK_DEFAULT,
    EXT_SLOT_MIN_ID,
    FLAG_UNLOCK_BIG_PICKER,
    SHORT_TITLE_TABLE_VA,
    SLOT_KIND_GFORCE_RING_F32,
    SMALL_PICKER_TABLE_VA,
)
from tools._mfd_config.presentation import (
    append_default_native_view_metas,
    append_view_meta,
    compile_ext_dial_slot,
    compile_special_slot,
    compile_stock_dial_slot,
    patch_graph_ticks,
)
from tools._mfd_config.spec_parser import TomlMap, _float_val, _int_val
from tools._mfd_config.string_pool import StringPoolAllocator
from tools._mfd_config.tables import (
    BIG_PICKER_INDEX_BY_INTERNAL,
    SHORT_TITLE_INDEX_BY_INTERNAL,
    SMALL_PICKER_INDEX_BY_INTERNAL,
    SPECIAL_CANVAS_TITLE_VAS,
    UNSUPPORTED_SCALAR_SLOTS,
    SlotMetadata,
)
from tools._mfd_config.types import (
    CompiledDescriptor,
    CompiledExtSlot,
    CompiledViewMeta,
    ComputedSpec,
    MfdConfigError,
    SignalSpec,
    choose_fixed_point_scale,
    is_whitelisted_ram_va,
)


@dataclass(frozen=True)
class EffSignal:
    scale: float
    offset: float
    valid_min: float
    valid_max: float
    unit: str


@dataclass(frozen=True)
class _SourceEval:
    can_id: int
    can_id_idx: int
    start_byte: int
    start_bit: int
    bit_length: int
    dflags: int
    reserved_u32: int
    raw_min: int
    raw_max: int
    sig: EffSignal


@dataclass(frozen=True)
class _DescriptorMath:
    scale_fp: int
    rshift: int
    offset_out: int
    valid_min: int
    valid_max: int
    clamp_min: int
    clamp_max: int


def _comp_input_mult(comp: ComputedSpec) -> float:
    if comp.op_code in (COMP_OP_BIT_OR, COMP_OP_FALLBACK_OR):
        return 1.0
    if comp.op_code == COMP_OP_DV_DT:
        return 100.0
    return 1000.0


@dataclass
class SlotCompileContext:
    signals: dict[str, SignalSpec]
    computeds: dict[str, ComputedSpec]
    can_id_index: dict[int, int]
    flags: int
    default_timeout_ms: int
    str_alloc: StringPoolAllocator = field(default_factory=StringPoolAllocator)
    ram_patches: dict[int, int] = field(default_factory=dict)
    dial_fmt: bytearray = field(default_factory=lambda: bytearray(64))
    descriptors: list[CompiledDescriptor] = field(default_factory=list)
    ext_slots: list[CompiledExtSlot] = field(default_factory=list)
    view_metas: list[CompiledViewMeta] = field(default_factory=list)
    intermediate_cache: dict[tuple[str, float], int] = field(default_factory=dict)

    def add_patch(self, va: int, val_u32: int) -> None:
        if not is_whitelisted_ram_va(va):
            raise MfdConfigError(
                f"Internal error: patch VA {va:#010x} outside whitelist"
            )
        self.ram_patches[va] = val_u32 & 0xFFFFFFFF

    def _spec_eng_bounds(self, spec_name: str) -> tuple[float, float]:
        sp = (
            self.signals[spec_name]
            if spec_name in self.signals
            else self.computeds[spec_name]
        )
        return sp.valid_min, sp.valid_max

    def _emit_signal_intermediate(
        self, s: SignalSpec, out_mult: float, timeout_ticks: int
    ) -> int:
        dflags = (
            DESC_FLAG_NO_PUBLISH | DESC_FLAG_TIMEOUT_DISABLE | DESC_FLAG_INVALID_HOLD
        )
        if s.is_signed:
            dflags |= DESC_FLAG_SIGNED
        if s.big_endian:
            dflags |= DESC_FLAG_BIG_ENDIAN
        res_u32 = 0
        if s.lookup:
            dflags |= DESC_FLAG_LOOKUP_MAP
            res_u32 = self.str_alloc.alloc_lut(s.lookup, s.lookup_default)
            r_min = 0
            r_max = max(*s.lookup, s.lookup_default, 1)
        else:
            r_min = -(1 << (s.bit_length - 1)) if s.is_signed else 0
            r_max = (
                (1 << (s.bit_length - 1)) - 1
                if s.is_signed
                else (1 << s.bit_length) - 1
            )
        eff_scale = s.scale * out_mult
        off_i = round(s.offset * out_mult)
        sc_fp, rsh = choose_fixed_point_scale(eff_scale, r_min, r_max, offset_out=off_i)
        v_lo = math.floor(min(s.valid_min, s.valid_max) * out_mult)
        v_hi = math.ceil(max(s.valid_min, s.valid_max) * out_mult)
        idx = len(self.descriptors)
        self.descriptors.append(
            CompiledDescriptor(
                can_id=s.can_id,
                can_id_idx=self.can_id_index[s.can_id],
                start_byte=s.start_byte,
                start_bit=s.start_bit,
                bit_length=s.bit_length,
                flags=dflags,
                target_ext_id=0,
                slot_kind=0,
                rshift=rsh,
                ring_idx=0,
                timeout_ticks=timeout_ticks,
                scale_fp=sc_fp,
                offset_out=off_i,
                valid_min=v_lo,
                valid_max=v_hi,
                clamp_min=v_lo,
                clamp_max=v_hi,
                reserved=res_u32,
            )
        )
        return idx

    def _emit_intermediate(
        self, spec_name: str, out_mult: float, timeout_ticks: int
    ) -> int:
        key = (spec_name, out_mult)
        if key in self.intermediate_cache:
            return self.intermediate_cache[key]
        if spec_name in self.signals:
            idx = self._emit_signal_intermediate(
                self.signals[spec_name], out_mult, timeout_ticks
            )
            self.intermediate_cache[key] = idx
            return idx

        comp = self.computeds[spec_name]
        in_mult = _comp_input_mult(comp)
        src_indices = [
            self._emit_intermediate(dep, in_mult, timeout_ticks) for dep in comp.sources
        ]
        src_a = src_indices[0]
        src_b = src_indices[1] if len(src_indices) > 1 else 0
        period_ticks = (
            (comp.period_ms + 9) // 10 if comp.op_code == COMP_OP_DV_DT else 0
        )
        dflags = DESC_FLAG_COMPUTED | DESC_FLAG_NO_PUBLISH | DESC_FLAG_TIMEOUT_DISABLE
        res_u32 = 0
        if comp.lookup:
            dflags |= DESC_FLAG_LOOKUP_MAP
            res_u32 = self.str_alloc.alloc_lut(comp.lookup, comp.lookup_default)
            c_raw_min = 0
            c_raw_max = max(*comp.lookup, comp.lookup_default, 1)
            eff_scale = comp.scale * out_mult
        elif comp.op_code == COMP_OP_DV_DT:
            period_s = period_ticks * 0.01
            eff_scale = (comp.scale / (period_s * in_mult)) * out_mult
            slo, shi = self._spec_eng_bounds(comp.sources[0])
            span = max(abs(shi - slo), 1.0) * in_mult
            c_raw_max = min(math.ceil(span), 10_000_000)
            c_raw_min = -c_raw_max
        else:
            eff_scale = (comp.scale / in_mult) * out_mult
            bounds = [self._spec_eng_bounds(dep) for dep in comp.sources]
            max_abs = max(max(abs(lo), abs(hi)) for lo, hi in bounds) * in_mult * 2.0
            c_raw_max = max(min(math.ceil(max_abs), 100_000_000), 1)
            c_raw_min = -c_raw_max
        off_i = round(comp.offset * out_mult)
        sc_fp, rsh = choose_fixed_point_scale(
            eff_scale, c_raw_min, c_raw_max, offset_out=off_i
        )
        v_lo = math.floor(min(comp.valid_min, comp.valid_max) * out_mult)
        v_hi = math.ceil(max(comp.valid_min, comp.valid_max) * out_mult)
        idx = len(self.descriptors)
        self.descriptors.append(
            CompiledDescriptor(
                can_id=0,
                can_id_idx=comp.op_code,
                start_byte=src_a,
                start_bit=src_b,
                bit_length=period_ticks,
                flags=dflags,
                target_ext_id=0,
                slot_kind=0,
                rshift=rsh,
                ring_idx=0,
                timeout_ticks=timeout_ticks,
                scale_fp=sc_fp,
                offset_out=off_i,
                valid_min=v_lo,
                valid_max=v_hi,
                clamp_min=v_lo,
                clamp_max=v_hi,
                reserved=res_u32,
            )
        )
        self.intermediate_cache[key] = idx
        return idx

    def _prepare_computed_source(
        self, spec: ComputedSpec, timeout_ticks: int, base_flags: int
    ) -> _SourceEval:
        dflags = base_flags | DESC_FLAG_COMPUTED
        reserved_u32 = 0
        in_mult = _comp_input_mult(spec)
        src_indices = [
            self._emit_intermediate(dep, in_mult, timeout_ticks) for dep in spec.sources
        ]
        bit_length = (spec.period_ms + 9) // 10 if spec.op_code == COMP_OP_DV_DT else 0
        if spec.lookup:
            dflags |= DESC_FLAG_LOOKUP_MAP
            reserved_u32 = self.str_alloc.alloc_lut(spec.lookup, spec.lookup_default)
            raw_min = 0
            raw_max = max(*spec.lookup, spec.lookup_default, 1)
            sig_scale = spec.scale
        elif spec.op_code == COMP_OP_DV_DT:
            period_s = bit_length * 0.01
            sig_scale = spec.scale / (period_s * in_mult)
            slo, shi = self._spec_eng_bounds(spec.sources[0])
            span = max(abs(shi - slo), 1.0) * in_mult
            raw_max = min(math.ceil(span), 10_000_000)
            raw_min = -raw_max
        else:
            sig_scale = spec.scale / in_mult
            bounds = [self._spec_eng_bounds(dep) for dep in spec.sources]
            max_abs = max(max(abs(lo), abs(hi)) for lo, hi in bounds) * in_mult * 2.0
            raw_max = max(min(math.ceil(max_abs), 100_000_000), 1)
            raw_min = -raw_max
        return _SourceEval(
            can_id=0,
            can_id_idx=spec.op_code,
            start_byte=src_indices[0],
            start_bit=src_indices[1] if len(src_indices) > 1 else 0,
            bit_length=bit_length,
            dflags=dflags,
            reserved_u32=reserved_u32,
            raw_min=raw_min,
            raw_max=raw_max,
            sig=EffSignal(
                scale=sig_scale,
                offset=spec.offset,
                valid_min=spec.valid_min,
                valid_max=spec.valid_max,
                unit=spec.unit,
            ),
        )

    def _prepare_signal_source(self, spec: SignalSpec, base_flags: int) -> _SourceEval:
        dflags = base_flags
        reserved_u32 = 0
        if spec.is_signed:
            dflags |= DESC_FLAG_SIGNED
        if spec.big_endian:
            dflags |= DESC_FLAG_BIG_ENDIAN
        if spec.lookup:
            dflags |= DESC_FLAG_LOOKUP_MAP
            reserved_u32 = self.str_alloc.alloc_lut(spec.lookup, spec.lookup_default)
            raw_min = 0
            raw_max = max(*spec.lookup, spec.lookup_default, 1)
        else:
            raw_min = -(1 << (spec.bit_length - 1)) if spec.is_signed else 0
            raw_max = (
                (1 << (spec.bit_length - 1)) - 1
                if spec.is_signed
                else (1 << spec.bit_length) - 1
            )
        return _SourceEval(
            can_id=spec.can_id,
            can_id_idx=self.can_id_index[spec.can_id],
            start_byte=spec.start_byte,
            start_bit=spec.start_bit,
            bit_length=spec.bit_length,
            dflags=dflags,
            reserved_u32=reserved_u32,
            raw_min=raw_min,
            raw_max=raw_max,
            sig=EffSignal(
                scale=spec.scale,
                offset=spec.offset,
                valid_min=spec.valid_min,
                valid_max=spec.valid_max,
                unit=spec.unit,
            ),
        )

    def _compile_graph_slot(
        self,
        meta: SlotMetadata,
        cfg: TomlMap,
        src: _SourceEval,
        title_sid: int | None,
    ) -> _DescriptorMath:
        sig = src.sig
        g_min = _float_val(cfg.get("graph_min", sig.valid_min))
        g_max = _float_val(cfg.get("graph_max", sig.valid_max))
        if g_max <= g_min:
            raise MfdConfigError(f"Slot {meta.name}: graph_max must exceed graph_min")
        y_lo, y_hi = (-1.5, 1.5) if meta.graph_bipolar else (0.0, 1.5)
        span_ratio = (y_hi - y_lo) / (g_max - g_min)
        q16_scale = sig.scale * span_ratio * 65536.0
        q16_offset = ((sig.offset - g_min) * span_ratio + y_lo) * 65536.0
        offset_out = round(q16_offset)
        scale_fp, rshift = choose_fixed_point_scale(
            q16_scale, src.raw_min, src.raw_max, offset_out=offset_out
        )
        v_lo_f = ((sig.valid_min - g_min) * span_ratio + y_lo) * 65536.0
        v_hi_f = ((sig.valid_max - g_min) * span_ratio + y_lo) * 65536.0
        if title_sid is not None and meta.internal_id in SPECIAL_CANVAS_TITLE_VAS:
            for va in SPECIAL_CANVAS_TITLE_VAS[meta.internal_id]:
                self.add_patch(va, title_sid)
        gticks = cfg.get("graph_ticks")
        if isinstance(gticks, list) and gticks:
            patch_graph_ticks(self, meta, gticks, (g_min, g_max))
        return _DescriptorMath(
            scale_fp=scale_fp,
            rshift=rshift,
            offset_out=offset_out,
            valid_min=max(-0x7FFFFFFF, math.floor(min(v_lo_f, v_hi_f))),
            valid_max=min(0x7FFFFFFF, math.ceil(max(v_lo_f, v_hi_f))),
            clamp_min=round(y_lo * 65536.0),
            clamp_max=round(y_hi * 65536.0),
        )

    def _compile_scalar_slot(
        self,
        meta: SlotMetadata,
        cfg: TomlMap,
        src: _SourceEval,
        title_sid: int | None,
    ) -> _DescriptorMath:
        sig = src.sig
        fmt_name = str(cfg.get("digital_format", "default")).lower()
        if fmt_name not in DIAL_FMT_NAMES:
            raise MfdConfigError(
                f"Slot {meta.name}: unknown digital_format {fmt_name!r}; "
                f"valid: {sorted(DIAL_FMT_NAMES)}"
            )
        fmt_code = DIAL_FMT_NAMES[fmt_name]
        if meta.is_dial:
            self.dial_fmt[meta.internal_id] = (
                DIAL_FMT_INT
                if (
                    meta.internal_id >= EXT_SLOT_MIN_ID
                    and fmt_code == DIAL_FMT_STOCK_DEFAULT
                )
                else fmt_code
            )
            mult = DIAL_FMT_MULTIPLIER[fmt_code]
        elif meta.ext_id == 9:
            if sig.valid_min < 0.0:
                raise MfdConfigError(
                    f"Slot {meta.name}: speed renderer requires non-negative valid_min, "
                    f"got {sig.valid_min}"
                )
            mult = 100.0
        else:
            mult = 1.0

        if meta.ext_id == 11 and ("bar_min" in cfg or "bar_max" in cfg):
            bar_min = _float_val(cfg.get("bar_min", sig.valid_min))
            bar_max = _float_val(cfg.get("bar_max", sig.valid_max))
            if bar_max <= bar_min:
                raise MfdConfigError(f"Slot {meta.name}: bar_max must exceed bar_min")
            bar_ratio = 50.0 / (bar_max - bar_min)
            offset_out = round((sig.offset - bar_min) * bar_ratio)
            scale_fp, rshift = choose_fixed_point_scale(
                sig.scale * bar_ratio, src.raw_min, src.raw_max, offset_out=offset_out
            )
            v_lo = (sig.valid_min - bar_min) * bar_ratio
            v_hi = (sig.valid_max - bar_min) * bar_ratio
            math_out = _DescriptorMath(
                scale_fp=scale_fp,
                rshift=rshift,
                offset_out=offset_out,
                valid_min=math.floor(min(v_lo, v_hi)),
                valid_max=math.ceil(max(v_lo, v_hi)),
                clamp_min=0,
                clamp_max=50,
            )
        else:
            offset_out = round(sig.offset * mult)
            scale_fp, rshift = choose_fixed_point_scale(
                sig.scale * mult, src.raw_min, src.raw_max, offset_out=offset_out
            )
            v_lo = sig.valid_min * mult
            v_hi = sig.valid_max * mult
            valid_min_i = math.floor(min(v_lo, v_hi))
            valid_max_i = math.ceil(max(v_lo, v_hi))
            math_out = _DescriptorMath(
                scale_fp=scale_fp,
                rshift=rshift,
                offset_out=offset_out,
                valid_min=valid_min_i,
                valid_max=valid_max_i,
                clamp_min=valid_min_i,
                clamp_max=valid_max_i,
            )

        if meta.is_dial and meta.internal_id >= EXT_SLOT_MIN_ID:
            compile_ext_dial_slot(self, meta, cfg, sig, (fmt_code, mult, title_sid))
        elif meta.is_dial:
            compile_stock_dial_slot(self, meta, cfg, sig, (mult, title_sid))
        else:
            compile_special_slot(self, meta, cfg, sig, title_sid)
        return math_out

    def _patch_slot_picker_titles(self, meta: SlotMetadata, cfg: TomlMap) -> int | None:
        title_str = cfg.get("title")
        title_sid = self.str_alloc.intern(str(title_str)) if title_str else None
        picker_desc = cfg.get("picker_desc")
        desc_sid = self.str_alloc.intern(str(picker_desc)) if picker_desc else title_sid
        if title_sid is not None and meta.internal_id in SHORT_TITLE_INDEX_BY_INTERNAL:
            st_idx = SHORT_TITLE_INDEX_BY_INTERNAL[meta.internal_id]
            self.add_patch(SHORT_TITLE_TABLE_VA + st_idx * 12 + 4, title_sid)
        if desc_sid is not None:
            if (
                not (self.flags & FLAG_UNLOCK_BIG_PICKER)
                and meta.internal_id in BIG_PICKER_INDEX_BY_INTERNAL
            ):
                bp_idx = BIG_PICKER_INDEX_BY_INTERNAL[meta.internal_id]
                self.add_patch(BIG_PICKER_TABLE_VA + bp_idx * 20 + 8, desc_sid)
            if meta.internal_id in SMALL_PICKER_INDEX_BY_INTERNAL:
                sp_idx = SMALL_PICKER_INDEX_BY_INTERNAL[meta.internal_id]
                self.add_patch(SMALL_PICKER_TABLE_VA + sp_idx * 20 + 8, desc_sid)
        return title_sid

    def compile_slot(
        self, meta: SlotMetadata, cfg: TomlMap, spec: SignalSpec | ComputedSpec
    ) -> None:
        if meta.name in UNSUPPORTED_SCALAR_SLOTS or (
            meta.name == "gear"
            and not (
                isinstance(spec, ComputedSpec)
                and spec.op_code in (COMP_OP_BIT_OR, COMP_OP_FALLBACK_OR)
            )
        ):
            raise MfdConfigError(
                f"Slot {meta.name!r} (ext {meta.ext_id}) expects a multi-field packed "
                "bitmask in stock APP.BIN and cannot accept a plain scalar signal directly"
            )
        timeout_ms = _int_val(cfg.get("timeout_ms", self.default_timeout_ms))
        if timeout_ms < 10 or timeout_ms > 655350:
            raise MfdConfigError(
                f"Slot {meta.name}: timeout_ms must be in 10..655350 ms, got {timeout_ms}"
            )
        timeout_ticks = (timeout_ms + 9) // 10
        timeout_strategy = str(cfg.get("timeout_strategy", "disable_route"))
        if timeout_strategy not in ("disable_route", "hold_last"):
            raise MfdConfigError(
                f"Slot {meta.name}: unknown timeout_strategy {timeout_strategy!r} "
                "(valid: 'disable_route', 'hold_last')"
            )
        invalid_strategy = str(cfg.get("invalid_strategy", "hold_last"))
        if invalid_strategy not in ("hold_last", "disable_route"):
            raise MfdConfigError(
                f"Slot {meta.name}: unknown invalid_strategy {invalid_strategy!r} "
                "(valid: 'hold_last', 'disable_route')"
            )

        base_flags = 0
        if timeout_strategy == "disable_route":
            base_flags |= DESC_FLAG_TIMEOUT_DISABLE
        if invalid_strategy == "hold_last":
            base_flags |= DESC_FLAG_INVALID_HOLD
        src = (
            self._prepare_computed_source(spec, timeout_ticks, base_flags)
            if isinstance(spec, ComputedSpec)
            else self._prepare_signal_source(spec, base_flags)
        )
        title_sid = self._patch_slot_picker_titles(meta, cfg)
        if meta.slot_kind == SLOT_KIND_GFORCE_RING_F32:
            math_out = self._compile_graph_slot(meta, cfg, src, title_sid)
        else:
            math_out = self._compile_scalar_slot(meta, cfg, src, title_sid)

        append_view_meta(self, meta, cfg, src.sig)
        self.descriptors.append(
            CompiledDescriptor(
                can_id=src.can_id,
                can_id_idx=src.can_id_idx,
                start_byte=src.start_byte,
                start_bit=src.start_bit,
                bit_length=src.bit_length,
                flags=src.dflags,
                target_ext_id=meta.ext_id,
                slot_kind=meta.slot_kind,
                rshift=math_out.rshift,
                ring_idx=meta.ring_idx,
                timeout_ticks=timeout_ticks,
                scale_fp=math_out.scale_fp,
                offset_out=math_out.offset_out,
                valid_min=math_out.valid_min,
                valid_max=math_out.valid_max,
                clamp_min=math_out.clamp_min,
                clamp_max=math_out.clamp_max,
                reserved=src.reserved_u32,
            )
        )

    def append_default_native_view_metas(self) -> None:
        append_default_native_view_metas(self)

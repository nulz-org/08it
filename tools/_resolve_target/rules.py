"""Multi-pass disambiguation rules and full APP.BIN image symbol resolution."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import TYPE_CHECKING, Any

from tools._resolve_target.catalog import (
    RUNTIME_BASE,
    SCHEMA_VERSION,
    X2J92044_LAYOUT_REF,
    X2J92044_SHA256,
)
from tools._resolve_target.layout import (
    detect_index_caves,
    detect_layout,
    detect_stage0_nop_cave,
    detect_vmenu_tts_tail,
)
from tools._resolve_target.signatures import (
    AppHeader,
    ResolverError,
    collect_literal_pool_values,
    in_section,
    load_signatures,
    parse_app_header,
    search_signature,
)

if TYPE_CHECKING:
    from collections.abc import Callable


@dataclass(frozen=True)
class _RuleContext:
    data: bytes
    hdr: AppHeader
    rule: dict[str, Any]
    candidates: list[int]
    resolved: dict[str, int]


def _rule_caller_lit(ctx: _RuleContext) -> int | None:
    for caller_name, scan_size in ctx.rule["callers"]:
        cva = ctx.resolved.get(caller_name)
        if cva is None:
            continue
        lits = set(collect_literal_pool_values(ctx.data, ctx.hdr, cva, scan_size))
        narrowed = [va for va in ctx.candidates if va in lits]
        if len(narrowed) == 1:
            return narrowed[0]
    return None


def _rule_caller_lit_nth(ctx: _RuleContext) -> int | None:
    cva = ctx.resolved.get(ctx.rule["caller"])
    if cva is None:
        return None
    lits = collect_literal_pool_values(ctx.data, ctx.hdr, cva, ctx.rule["scan_size"])
    cand_set = set(ctx.candidates)
    ordered = [va for va in lits if va in cand_set]
    nth = int(ctx.rule["nth"])
    return ordered[nth] if len(ordered) > nth else None


def _rule_near_anchor(ctx: _RuleContext) -> int | None:
    ava = ctx.resolved.get(ctx.rule["anchor"])
    if ava is None:
        return None
    lo = ava + int(ctx.rule["min_delta"])
    hi = ava + int(ctx.rule["max_delta"])
    narrowed = [va for va in ctx.candidates if lo <= va <= hi]
    return narrowed[0] if len(narrowed) == 1 else None


def _rule_near_anchor_nth(ctx: _RuleContext) -> int | None:
    ava = ctx.resolved.get(ctx.rule["anchor"])
    if ava is None:
        return None
    lo = ava + int(ctx.rule["min_delta"])
    hi = ava + int(ctx.rule["max_delta"])
    narrowed = sorted(va for va in ctx.candidates if lo <= va <= hi)
    nth = int(ctx.rule["nth"])
    return narrowed[nth] if len(narrowed) > nth else None


def _rule_fixed_offset(ctx: _RuleContext) -> int | None:
    ava = ctx.resolved.get(ctx.rule["anchor"])
    if ava is None:
        return None
    target = ava + int(ctx.rule["offset"])
    if not (ctx.hdr.text_start <= target < ctx.hdr.text_end - 8):
        return None
    prologue = ctx.rule.get("prologue") or ctx.rule.get("verify_prologue")
    if prologue:
        exp = bytes.fromhex(prologue)
        if ctx.data[target - RUNTIME_BASE : target - RUNTIME_BASE + len(exp)] != exp:
            return None
    return target


def _rule_caller_lit_text(ctx: _RuleContext) -> int | None:
    cva = ctx.resolved.get(ctx.rule["caller"])
    if cva is None:
        return None
    lits = collect_literal_pool_values(ctx.data, ctx.hdr, cva, ctx.rule["scan_size"])
    lo = cva + int(ctx.rule["match_min_va_delta"])
    hi = cva + int(ctx.rule["match_max_va_delta"])
    prologue = bytes.fromhex(ctx.rule["prologue"]) if "prologue" in ctx.rule else None
    near_before = ctx.rule.get("near_before")
    nb_va: int | None = None
    nb_span = 0
    if near_before:
        nb_va = ctx.resolved.get(near_before[0])
        if nb_va is None:
            return None
        nb_span = int(near_before[1])

    matches: list[int] = []
    for val in lits:
        if not (ctx.hdr.text_start <= val < ctx.hdr.text_end) or not (lo <= val <= hi):
            continue
        if nb_va is not None and not (nb_va - nb_span <= val < nb_va):
            continue
        if (
            prologue is not None
            and ctx.data[val - RUNTIME_BASE : val - RUNTIME_BASE + len(prologue)]
            != prologue
        ):
            continue
        matches.append(val)
    if "nth" in ctx.rule:
        nth = int(ctx.rule["nth"])
        return matches[nth] if len(matches) > nth else None
    return matches[0] if len(matches) == 1 else None


def _rule_next_func_after(ctx: _RuleContext) -> int | None:
    ava = ctx.resolved.get(ctx.rule["anchor"])
    if ava is None:
        return None
    prologue = bytes.fromhex(ctx.rule["prologue"])
    lo = ava + int(ctx.rule["min_delta"])
    hi = min(ava + int(ctx.rule["max_delta"]), ctx.hdr.text_end - len(prologue))
    hits = [
        va
        for va in range(lo, hi, 2)
        if ctx.data[va - RUNTIME_BASE : va - RUNTIME_BASE + len(prologue)] == prologue
    ]
    return hits[0] if len(hits) == 1 else None


def _rule_vtable_between(ctx: _RuleContext) -> int | None:
    v0 = ctx.resolved.get(ctx.rule["first"])
    v2 = ctx.resolved.get(ctx.rule["third"])
    if v0 is None or v2 is None:
        return None
    p0 = struct.pack("<I", v0)
    pos = 0
    found: list[int] = []
    end = ctx.hdr.data_end - RUNTIME_BASE - 12
    while pos < end:
        idx = ctx.data.find(p0, pos, end)
        if idx < 0:
            break
        if (idx & 3) == 0 and struct.unpack_from("<I", ctx.data, idx + 8)[0] == v2:
            v1 = struct.unpack_from("<I", ctx.data, idx + 4)[0]
            if ctx.hdr.text_start <= v1 < ctx.hdr.text_end:
                found.append(v1)
        pos = idx + 4
    return found[0] if len(found) == 1 else None


def _rule_string_xref_func(ctx: _RuleContext) -> int | None:
    min_va = ctx.resolved.get(ctx.rule["min_anchor"])
    max_va = ctx.resolved.get(ctx.rule["max_anchor"])
    if min_va is None or max_va is None:
        return None
    needle = ctx.rule["needle"].encode("ascii") + b"\x00"
    s_off = ctx.data.find(needle)
    if s_off < 0:
        return None
    s_va = RUNTIME_BASE + s_off
    xref_off = ctx.data.find(
        struct.pack("<I", s_va),
        min_va - RUNTIME_BASE,
        max_va - RUNTIME_BASE,
    )
    if xref_off < 0:
        return None
    xref_va = RUNTIME_BASE + xref_off
    for va in range(xref_va - 4, max(min_va, xref_va - 0x140), -2):
        w0, w1 = struct.unpack_from("<HH", ctx.data, va - RUNTIME_BASE)
        if w0 == 0x2F86 and w1 in (0x2F96, 0x2FE6, 0x4F22):
            return va
    return None


def _rule_from_palette_xref_init(ctx: _RuleContext) -> int | None:
    rest_va = ctx.resolved.get(ctx.rule["anchor"])
    if rest_va is None:
        return None
    bss_lits = [
        v
        for v in collect_literal_pool_values(ctx.data, ctx.hdr, rest_va, 0x60)
        if in_section(ctx.hdr, v, "bss")
    ]
    if len(bss_lits) < 2:
        return None
    pal_va = bss_lits[1]
    scan_lo = max(ctx.hdr.text_start, rest_va - 0x2200)
    scan_hi = rest_va - 0x1000
    pat = struct.pack("<I", pal_va)
    xref_off = ctx.data.find(pat, scan_lo - RUNTIME_BASE, scan_hi - RUNTIME_BASE)
    if xref_off < 0:
        return None
    xref_va = RUNTIME_BASE + xref_off
    for va in range(xref_va - 0x20, max(scan_lo, xref_va - 0x200), -2):
        w0, w1, w2 = struct.unpack_from("<HHH", ctx.data, va - RUNTIME_BASE)
        if w0 == 0x2F86 and w1 == 0x2F96 and w2 == 0x2FA6:
            return va
    return None


def _rule_from_restore_flag_before(ctx: _RuleContext) -> int | None:
    pal_init_va = ctx.resolved.get(ctx.rule["anchor"])
    save_va = ctx.resolved.get("HMI_saveMeterInfo")
    if pal_init_va is None or save_va is None:
        return None
    data_lits = [
        v
        for v in collect_literal_pool_values(ctx.data, ctx.hdr, save_va, 0x40)
        if in_section(ctx.hdr, v, "data")
    ]
    if not data_lits:
        return None
    rf_va = data_lits[0]
    scan_lo = max(ctx.hdr.text_start, pal_init_va - int(ctx.rule["max_back"]))
    pat = struct.pack("<I", rf_va)
    xref_off = ctx.data.rfind(pat, scan_lo - RUNTIME_BASE, pal_init_va - RUNTIME_BASE)
    if xref_off < 0:
        return None
    xref_va = RUNTIME_BASE + xref_off
    for va in range(xref_va - 8, max(scan_lo, xref_va - 0x200), -2):
        w0, w1 = struct.unpack_from("<HH", ctx.data, va - RUNTIME_BASE)
        if w0 == 0x2F86 and w1 in (0x2F96, 0x2FE6, 0x4F22):
            return va
    return None


def _rule_func_calling_both(ctx: _RuleContext) -> int | None:
    va_a = ctx.resolved.get(ctx.rule["callee_a"])
    va_b = ctx.resolved.get(ctx.rule["callee_b"])
    if va_a is None or va_b is None:
        return None
    lo = va_a + int(ctx.rule["min_delta_from_a"])
    hi = va_a + int(ctx.rule["max_delta_from_a"])
    pa, pb = struct.pack("<I", va_a), struct.pack("<I", va_b)
    off_a = ctx.data.find(pa, lo - RUNTIME_BASE, hi - RUNTIME_BASE)
    off_b = ctx.data.find(pb, lo - RUNTIME_BASE, hi - RUNTIME_BASE)
    if off_a < 0 or off_b < 0:
        return None
    first_ref = RUNTIME_BASE + min(off_a, off_b)
    for va in range(first_ref - 8, max(lo - 0x480, first_ref - 0x480), -2):
        w0, w1, w2 = struct.unpack_from("<HHH", ctx.data, va - RUNTIME_BASE)
        if w0 == 0x2F86 and w1 == 0x2F96 and w2 == 0x2FA6:
            return va
    return None


_FUNCTION_RULE_HANDLERS: dict[str, Callable[[_RuleContext], int | None]] = {
    "caller_lit": _rule_caller_lit,
    "caller_lit_nth": _rule_caller_lit_nth,
    "near_anchor": _rule_near_anchor,
    "near_anchor_nth": _rule_near_anchor_nth,
    "fixed_offset": _rule_fixed_offset,
    "caller_lit_text": _rule_caller_lit_text,
    "next_func_after": _rule_next_func_after,
    "vtable_between": _rule_vtable_between,
    "string_xref_func": _rule_string_xref_func,
    "from_palette_xref_init": _rule_from_palette_xref_init,
    "from_restore_flag_before": _rule_from_restore_flag_before,
    "func_calling_both": _rule_func_calling_both,
}


def apply_function_rule(
    data: bytes,
    hdr: AppHeader,
    rule: dict[str, Any],
    candidates: list[int],
    resolved: dict[str, int],
) -> int | None:
    kind = rule["kind"]
    handler = _FUNCTION_RULE_HANDLERS.get(kind)
    if handler is None:
        raise ResolverError(f"unknown function rule kind {kind!r}")
    return handler(
        _RuleContext(
            data=data, hdr=hdr, rule=rule, candidates=candidates, resolved=resolved
        )
    )


def resolve_global(
    data: bytes,
    hdr: AppHeader,
    rule: dict[str, Any],
    resolved_funcs: dict[str, int],
    ui_string_table_va: int | None,
) -> int | None:
    kind = rule["kind"]
    if kind == "lang_table_first_ptr":
        return ui_string_table_va
    if kind == "string_exact":
        needle = bytes.fromhex(rule["needle_hex"])
        idx = data.find(needle)
        if idx < 0:
            return None
        return RUNTIME_BASE + idx + int(rule.get("offset", 0))
    if kind == "anchor_lit":
        ava = resolved_funcs.get(rule["anchor"])
        if ava is None:
            return None
        section = rule["section"]
        lits = [
            v
            for v in collect_literal_pool_values(data, hdr, ava, int(rule["scan_size"]))
            if in_section(hdr, v, section)
        ]
        nth = int(rule["nth"])
        if len(lits) <= nth:
            return None
        return lits[nth] + int(rule.get("offset", 0))
    raise ResolverError(f"unknown global rule kind {kind!r}")


def _resolve_all_functions(
    data: bytes,
    hdr: AppHeader,
    func_specs: dict[str, Any],
) -> tuple[dict[str, int], dict[str, list[int]]]:
    text = data[: hdr.text_end - RUNTIME_BASE]
    candidates: dict[str, list[int]] = {}
    resolved: dict[str, int] = {}
    for name, spec in func_specs.items():
        hits = search_signature(text, spec["sig"])
        candidates[name] = hits
        if len(hits) == 1:
            resolved[name] = hits[0]

    for _ in range(8):
        progressed = False
        for name, spec in func_specs.items():
            if name in resolved:
                continue
            rule = spec.get("rule")
            if not rule:
                continue
            va = apply_function_rule(data, hdr, rule, candidates[name], resolved)
            if va is not None:
                resolved[name] = va
                progressed = True
        if not progressed:
            break
    return resolved, candidates


def _partition_functions(
    func_specs: dict[str, Any],
    resolved: dict[str, int],
    candidates: dict[str, list[int]],
    unresolved: dict[str, str],
) -> tuple[dict[str, int], dict[str, int]]:
    sfl1_map: dict[str, int] = {}
    core_map: dict[str, int] = {}
    for name, spec in func_specs.items():
        va = resolved.get(name)
        if va is None:
            cnt = len(candidates[name])
            unresolved[name] = "absent" if cnt == 0 else f"ambiguous:{cnt}"
            continue
        if spec["category"] == "sfl1_primitives":
            sfl1_map[name] = va
        else:
            core_map[name] = va
    return sfl1_map, core_map


def resolve_app_image(
    data: bytes,
    signatures: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve all symbols, caves, and structural layout for an 08IT APP.BIN."""
    if signatures is None:
        signatures = load_signatures()

    hdr = parse_app_header(data)
    func_specs: dict[str, Any] = signatures["functions"]
    global_specs: dict[str, Any] = signatures["globals"]

    resolved_all_funcs, candidates = _resolve_all_functions(data, hdr, func_specs)

    stage0_cave = detect_stage0_nop_cave(data, hdr)
    select_lang_va = resolved_all_funcs.get("HMI_LANG_selectLanguage")
    if select_lang_va is None:
        raise ResolverError("HMI_LANG_selectLanguage could not be resolved")
    index_str_pool, index_ptr_table, ui_string_table_va = detect_index_caves(
        data, hdr, select_lang_va
    )
    vmenu_tts_tail = detect_vmenu_tts_tail(data, hdr)

    resolved_globals: dict[str, int] = {}
    unresolved: dict[str, str] = {}
    for gname, grule in global_specs.items():
        va = resolve_global(data, hdr, grule, resolved_all_funcs, ui_string_table_va)
        if va is not None:
            resolved_globals[gname] = va
        else:
            unresolved[gname] = "unresolved_global"

    sfl1_map, core_map = _partition_functions(
        func_specs, resolved_all_funcs, candidates, unresolved
    )
    layout = detect_layout(data, hdr, resolved_all_funcs, resolved_globals)

    sfl1_total = sum(
        1 for s in func_specs.values() if s["category"] == "sfl1_primitives"
    )
    core_total = sum(1 for s in func_specs.values() if s["category"] == "functions")
    sfl1_hud_required = (
        "DU_setDim",
        "DU_isPlaneVisible",
        "DU_setPos",
        "DU_setWin",
        "XGL_swapLayer",
        "DU_setPlaneVisible",
    )
    sfl1_ready = len(sfl1_map) == sfl1_total and all(
        name in core_map for name in sfl1_hud_required
    )
    layer2_struct_delta = any(layout[k] != v for k, v in X2J92044_LAYOUT_REF.items())

    if hdr.release == "X2J92044" and hdr.sha256 == X2J92044_SHA256:
        support_tier = "hardware_verified"
    elif sfl1_ready:
        support_tier = "experimental_qemu"
    else:
        support_tier = "unverified"

    return {
        "schema_version": SCHEMA_VERSION,
        "image": {
            "release": hdr.release,
            "family": hdr.family,
            "firmware_id": hdr.firmware_id,
            "internal_name": hdr.internal_name,
            "build_date": hdr.build_date,
            "build_timestamp": hdr.build_timestamp,
            "size_bytes": hdr.size_bytes,
            "sha256": hdr.sha256,
            "trailing_checksum_valid": hdr.trailing_checksum_valid,
            "runtime_base": hdr.runtime_base,
            "entry_va": hdr.entry_va,
            "text_start": hdr.text_start,
            "text_end": hdr.text_end,
            "data_start": hdr.data_start,
            "data_end": hdr.data_end,
            "bss_start": hdr.bss_start,
            "bss_end": hdr.bss_end,
        },
        "status": {
            "support_tier": support_tier,
            "sfl1_ready": sfl1_ready,
            "sfl1_resolved": len(sfl1_map),
            "sfl1_total": sfl1_total,
            "layer2_struct_delta": layer2_struct_delta,
            "functions_resolved": len(core_map),
            "functions_total": core_total,
            "globals_resolved": len(resolved_globals),
            "globals_total": len(global_specs),
        },
        "layout": layout,
        "caves": {
            "stage0_nop_cave": stage0_cave,
            "index_str_pool": index_str_pool,
            "index_ptr_table": index_ptr_table,
            "vmenu_tts_tail": vmenu_tts_tail,
        },
        "sfl1_primitives": sfl1_map,
        "functions": core_map,
        "globals": resolved_globals,
        "unresolved": unresolved,
    }

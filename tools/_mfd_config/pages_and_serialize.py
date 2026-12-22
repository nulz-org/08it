"""Page layout compiler, RAM run coalescer, and MFDC v3 binary serializer."""

from __future__ import annotations

import struct
import tomllib
from typing import TYPE_CHECKING, cast
import zlib

from tools._mfd_config.constants import (
    CAP_DIAL,
    CAP_ECO_BAR,
    CAP_GRAPH,
    CAP_NUMERIC,
    CAP_SPECIAL,
    CAP_TORQUE_BAR,
    CUSTOM_PALETTES_RAM_VA,
    FLAG_APPLY_DEFAULT_SCENES,
    FLAG_LINEAR_EXT6,
    FLAG_LINEAR_EXT8,
    FLAG_PHASE_B_VIEWS,
    FLAG_STRIP_FUEL_ECO,
    FLAG_UNLOCK_BIG_PICKER,
    MAX_DESCS,
    MAX_EXT_SLOTS,
    MAX_RAM_PATCH_WORDS,
    MAX_RAM_RUNS,
    MAX_STR_BINDS,
    MFDC_DESC_STRUCT,
    MFDC_EXT_SLOT_STRUCT,
    MFDC_HEADER_SIZE,
    MFDC_HEADER_STRUCT,
    MFDC_MAGIC,
    MFDC_MAX_SIZE,
    MFDC_PAGE_DEF_STRUCT,
    MFDC_RAM_RUN_HEADER_STRUCT,
    MFDC_STR_BIND_STRUCT,
    MFDC_VERSION,
    MFDC_VIEW_META_STRUCT,
    PAGE_LAYOUT_6SMALL,
    PAGE_LAYOUT_BIG_2SMALL,
    PHASE_B_UI_STRINGS,
    SCENE_SPECS,
    SPECIAL_SLOT_IDS,
    STOCK_DEFAULT_PAGE_TITLES,
    STOCK_DEFAULT_PAGES,
    VIEW_AUTO,
    VIEW_DIAL,
    VIEW_ECO_BAR,
    VIEW_GRAPH,
    VIEW_MODE_BY_NAME,
    VIEW_NUMERIC,
    VIEW_SPECIAL,
    VIEW_TORQUE_BAR,
)
from tools._mfd_config.slot_compiler import SlotCompileContext
from tools._mfd_config.spec_parser import (
    TomlMap,
    _int_val,
    load_signals_and_computeds,
    resolve_slots_and_can_ids,
)
from tools._mfd_config.tables import SLOT_CATALOG
from tools._mfd_config.types import (
    CompiledMfdConfig,
    CompiledPageDef,
    CompiledViewMeta,
    MfdConfigError,
)

if TYPE_CHECKING:
    from pathlib import Path

_VIEW_CAP_REQ: dict[int, int] = {
    VIEW_DIAL: CAP_DIAL,
    VIEW_NUMERIC: CAP_NUMERIC,
    VIEW_ECO_BAR: CAP_ECO_BAR,
    VIEW_GRAPH: CAP_GRAPH,
    VIEW_SPECIAL: CAP_SPECIAL,
    VIEW_TORQUE_BAR: CAP_TORQUE_BAR,
}


def _apply_custom_scenes(
    ctx: SlotCompileContext,
    raw_doc: TomlMap,
    custom_slot_ids_by_name: dict[str, int],
) -> None:
    custom_scenes = raw_doc.get("custom_scenes")
    if not isinstance(custom_scenes, dict):
        return
    ctx.flags |= FLAG_APPLY_DEFAULT_SCENES
    for scene_num in range(1, 5):
        key = f"custom_{scene_num}"
        if key not in custom_scenes:
            continue
        entries = custom_scenes[key]
        if not isinstance(entries, list) or len(entries) != 7:
            raise MfdConfigError(
                f"custom_scenes.{key} must have exactly 7 slot names/IDs"
            )
        for p_idx, item in enumerate(entries):
            if isinstance(item, int):
                int_id = item
            elif str(item) in ("none", "empty"):
                int_id = 1
            elif str(item) in SLOT_CATALOG:
                int_id = SLOT_CATALOG[str(item)].internal_id
            elif str(item) in custom_slot_ids_by_name:
                int_id = custom_slot_ids_by_name[str(item)]
            else:
                raise MfdConfigError(f"Unknown slot {item!r} in custom_scenes.{key}")
            ctx.add_patch(
                CUSTOM_PALETTES_RAM_VA + ((scene_num - 1) * 7 + p_idx) * 4, int_id
            )


def _validate_page_slot_view(
    page_key: str,
    raw_entry: object,
    parsed: tuple[str, str, int, int, int],
    vm_by_cid: dict[int, CompiledViewMeta],
) -> None:
    sname, vname, cid_i, vcode, pos = parsed
    if cid_i < 2 or vcode == VIEW_AUTO:
        return
    is_big = pos == 0
    if vcode == VIEW_GRAPH and not is_big:
        raise MfdConfigError(
            f"[pages.{page_key}]: view 'graph' requires a Big slot (pos 0), "
            f"got pos {pos} for {raw_entry!r}"
        )
    if vcode == VIEW_TORQUE_BAR and is_big:
        raise MfdConfigError(
            f"[pages.{page_key}]: view 'torque_bar' requires a Small slot, "
            f"got Big slot pos 0 for {raw_entry!r}"
        )
    vm = vm_by_cid.get(cid_i)
    if vm is not None:
        req_cap = _VIEW_CAP_REQ.get(vcode, 0)
        if req_cap and not (vm.capabilities & req_cap):
            raise MfdConfigError(
                f"[pages.{page_key}]: slot {sname!r} (cid={cid_i}) does not "
                f"support view {vname!r} (caps={vm.capabilities:#x})"
            )
    if vcode == VIEW_SPECIAL:
        if cid_i in (8, 10, 21, 27) and is_big:
            raise MfdConfigError(
                f"[pages.{page_key}]: native special view for {sname!r} "
                f"(cid={cid_i}) is Small-only"
            )
        if cid_i in (16, 17, 25) and not is_big:
            raise MfdConfigError(
                f"[pages.{page_key}]: native special view for {sname!r} "
                f"(cid={cid_i}) is Big-only"
            )


def _parse_page_entry(
    page_key: str,
    raw_entry: object,
    custom_slot_ids_by_name: dict[str, int],
) -> tuple[str, str, int, int]:
    entry_s = str(raw_entry).strip()
    if ":" in entry_s:
        sname, vname = entry_s.split(":", 1)
    else:
        sname, vname = entry_s, "auto"
    sname = sname.strip()
    vname = vname.strip().lower()
    if vname not in VIEW_MODE_BY_NAME:
        raise MfdConfigError(
            f"[pages.{page_key}]: unknown view {vname!r} in {raw_entry!r}"
        )
    vcode = VIEW_MODE_BY_NAME[vname]
    if sname in ("none", "empty", ""):
        return sname, vname, 1, VIEW_AUTO
    if sname in ("hidden", "0"):
        return sname, vname, 0, VIEW_AUTO
    if sname in SLOT_CATALOG:
        return sname, vname, SLOT_CATALOG[sname].internal_id, vcode
    if sname in custom_slot_ids_by_name:
        return sname, vname, custom_slot_ids_by_name[sname], vcode
    if sname in SPECIAL_SLOT_IDS:
        return sname, vname, SPECIAL_SLOT_IDS[sname], vcode
    raise MfdConfigError(f"[pages.{page_key}]: unknown slot {sname!r} in {raw_entry!r}")


def _resolve_page_positions(
    page_key: str, layout_str: str, lkind: int, slot_count: int
) -> tuple[int, ...]:
    if lkind == PAGE_LAYOUT_BIG_2SMALL and slot_count == 3:
        return (0, 3, 6)
    if lkind == PAGE_LAYOUT_6SMALL and slot_count == 6:
        return (1, 2, 3, 4, 5, 6)
    if slot_count == 7:
        return (0, 1, 2, 3, 4, 5, 6)
    expected = 3 if lkind == PAGE_LAYOUT_BIG_2SMALL else 6
    raise MfdConfigError(
        f"[pages.{page_key}]: layout {layout_str!r} expects "
        f"{expected} (or 7) slot entries"
    )


def _compile_single_page(
    ctx: SlotCompileContext,
    page_key: str,
    page_cfg: object,
    custom_slot_ids_by_name: dict[str, int],
    vm_by_cid: dict[int, CompiledViewMeta],
) -> tuple[int, str | None, CompiledPageDef | None]:
    pk = page_key.upper()
    if pk not in SCENE_SPECS:
        raise MfdConfigError(
            f"Unknown page {page_key!r} in [pages]; valid: {sorted(SCENE_SPECS)}"
        )
    if not isinstance(page_cfg, dict):
        raise MfdConfigError(f"[pages.{page_key}] must be a table")
    sc_id, def_row_idx, _title_va = SCENE_SPECS[pk]
    title = str(page_cfg["title"])[:19] if "title" in page_cfg else None
    layout_str = str(page_cfg.get("layout", "big_2small")).lower()
    if layout_str in ("big_2small", "1+2", "big"):
        lkind = PAGE_LAYOUT_BIG_2SMALL
    elif layout_str in ("6small", "6", "small6"):
        lkind = PAGE_LAYOUT_6SMALL
    else:
        raise MfdConfigError(f"[pages.{page_key}]: unknown layout {layout_str!r}")
    slots_raw = page_cfg.get("slots")
    if slots_raw is None:
        return sc_id, title, None
    if not isinstance(slots_raw, list):
        raise MfdConfigError(f"[pages.{page_key}].slots must be a list")
    positions = _resolve_page_positions(page_key, layout_str, lkind, len(slots_raw))
    cids_arr = [0] * 7
    views_arr = [VIEW_AUTO] * 7
    for pos, raw_entry in zip(positions, slots_raw, strict=True):
        sname, vname, cid_i, vcode = _parse_page_entry(
            page_key, raw_entry, custom_slot_ids_by_name
        )
        _validate_page_slot_view(
            page_key, raw_entry, (sname, vname, cid_i, vcode, pos), vm_by_cid
        )
        cids_arr[pos] = cid_i
        views_arr[pos] = vcode
    def_row_va = 0x0A170880 + def_row_idx * 32
    for p_i in range(7):
        ctx.add_patch(def_row_va + 4 + p_i * 4, cids_arr[p_i])
    return (
        sc_id,
        title,
        CompiledPageDef(
            scene_id=sc_id,
            cids=tuple(cids_arr),
            views=tuple(views_arr),
            layout_kind=lkind,
        ),
    )


def _compile_pages(
    ctx: SlotCompileContext,
    raw_doc: TomlMap,
    custom_slot_ids_by_name: dict[str, int],
) -> tuple[tuple[CompiledPageDef, ...], tuple[int, ...]]:
    page_defs_by_scene: dict[int, CompiledPageDef] = {
        sc: CompiledPageDef(
            scene_id=sc,
            cids=cids,
            views=(VIEW_AUTO,) * 7,
            layout_kind=lkind,
        )
        for sc, (cids, lkind) in STOCK_DEFAULT_PAGES.items()
    }
    page_titles_by_scene: dict[int, str] = dict(STOCK_DEFAULT_PAGE_TITLES)
    vm_by_cid = {vm.content_id: vm for vm in ctx.view_metas}
    pages_sec = raw_doc.get("pages")
    if isinstance(pages_sec, dict):
        for page_key_obj, page_cfg in pages_sec.items():
            sc_id, title, page_def = _compile_single_page(
                ctx, str(page_key_obj), page_cfg, custom_slot_ids_by_name, vm_by_cid
            )
            if title is not None:
                page_titles_by_scene[sc_id] = title
            if page_def is not None:
                page_defs_by_scene[sc_id] = page_def

    page_defs_sorted = tuple(page_defs_by_scene[sc] for sc in range(1, 12))
    title_va_by_scene = {sc_id: t_va for sc_id, _row, t_va in SCENE_SPECS.values()}
    ui_sids_list = [ctx.str_alloc.intern(s) for s in PHASE_B_UI_STRINGS]
    for sc in range(1, 12):
        pt_sid = ctx.str_alloc.alloc_unique(page_titles_by_scene[sc])
        ui_sids_list.append(pt_sid)
        ctx.add_patch(title_va_by_scene[sc], pt_sid)
    return page_defs_sorted, tuple(ui_sids_list)


def _coalesce_ram_runs(
    sorted_patches: tuple[tuple[int, int], ...],
) -> tuple[tuple[int, tuple[int, ...]], ...]:
    if not sorted_patches:
        return ()
    ram_runs_list: list[tuple[int, tuple[int, ...]]] = []
    run_va = sorted_patches[0][0]
    run_words = [sorted_patches[0][1]]
    for va, val in sorted_patches[1:]:
        if va == run_va + len(run_words) * 4:
            run_words.append(val)
        else:
            ram_runs_list.append((run_va, tuple(run_words)))
            run_va = va
            run_words = [val]
    ram_runs_list.append((run_va, tuple(run_words)))
    return tuple(ram_runs_list)


def _pack_ram_runs(ram_runs: tuple[tuple[int, tuple[int, ...]], ...]) -> bytes:
    patches_buf = bytearray()
    for r_va, r_words in ram_runs:
        if len(r_words) == 1:
            patches_buf.extend(struct.pack("<II", r_va | 1, r_words[0]))
        else:
            patches_buf.extend(MFDC_RAM_RUN_HEADER_STRUCT.pack(r_va, len(r_words)))
            for w in r_words:
                patches_buf.extend(struct.pack("<I", w))
    return bytes(patches_buf)


def _serialize_mfdc(
    ctx: SlotCompileContext,
    sorted_can_ids: tuple[int, ...],
    new_subcpu_rx: int,
    page_defs_sorted: tuple[CompiledPageDef, ...],
    ui_sids_tuple: tuple[int, ...],
) -> CompiledMfdConfig:
    str_binds, str_pool = ctx.str_alloc.build()
    sorted_patches = tuple(sorted(ctx.ram_patches.items()))
    ram_runs = _coalesce_ram_runs(sorted_patches)

    if len(ctx.descriptors) > MAX_DESCS:
        raise MfdConfigError(
            f"Too many descriptors ({len(ctx.descriptors)} > {MAX_DESCS})"
        )
    if len(str_binds) > MAX_STR_BINDS:
        raise MfdConfigError(
            f"Too many custom strings ({len(str_binds)} > {MAX_STR_BINDS})"
        )
    if len(ram_runs) > MAX_RAM_RUNS or len(sorted_patches) > MAX_RAM_PATCH_WORDS:
        raise MfdConfigError(
            f"Too many RAM patches ({len(ram_runs)} runs, {len(sorted_patches)} words)"
        )

    can_ids_bytes = b"".join(struct.pack("<H", cid) for cid in sorted_can_ids)
    if len(can_ids_bytes) % 4:
        can_ids_bytes += b"\x00\x00"

    descs_bytes = b"".join(
        MFDC_DESC_STRUCT.pack(
            d.can_id_idx,
            d.start_byte,
            d.start_bit,
            d.bit_length,
            d.flags,
            d.target_ext_id,
            d.slot_kind,
            d.rshift,
            d.ring_idx,
            d.timeout_ticks,
            d.scale_fp,
            d.offset_out,
            d.valid_min,
            d.valid_max,
            d.clamp_min,
            d.clamp_max,
            d.reserved,
        )
        for d in ctx.descriptors
    )
    binds_bytes = b"".join(
        MFDC_STR_BIND_STRUCT.pack(sid, off) for sid, off in str_binds
    )
    patches_bytes = _pack_ram_runs(ram_runs)

    ext_slots_sorted = tuple(sorted(ctx.ext_slots, key=lambda es: es.content_id))
    if len(ext_slots_sorted) > MAX_EXT_SLOTS:
        raise MfdConfigError(
            f"Too many Stage 2 custom slots ({len(ext_slots_sorted)} > {MAX_EXT_SLOTS})"
        )
    ext_slots_bytes = b"".join(
        MFDC_EXT_SLOT_STRUCT.pack(
            es.content_id,
            es.picker_str_id,
            es.short_str_id,
            es.slot_flags,
            *es.scale,
            *es.res,
        )
        for es in ext_slots_sorted
    )
    view_metas_sorted = tuple(sorted(ctx.view_metas, key=lambda vm: vm.content_id))
    view_metas_bytes = b"".join(
        MFDC_VIEW_META_STRUCT.pack(
            vm.content_id,
            vm.fmt,
            vm.capabilities,
            vm.flags,
            vm.title_sid,
            vm.unit_sid,
            vm.min_val,
            vm.max_val,
            vm.warn_low,
            vm.warn_high,
            vm.picker_sid,
            vm.min_sid,
            vm.mid_sid,
            vm.max_sid,
        )
        for vm in view_metas_sorted
    )
    page_defs_bytes = b"".join(
        MFDC_PAGE_DEF_STRUCT.pack(*pd.cids, *pd.views, pd.layout_kind, 0)
        for pd in page_defs_sorted
    )
    ui_sids_bytes = b"".join(struct.pack("<H", sid) for sid in ui_sids_tuple)
    if len(ui_sids_bytes) % 4:
        ui_sids_bytes += b"\x00\x00"

    can_ids_off = MFDC_HEADER_SIZE
    descs_off = can_ids_off + len(can_ids_bytes)
    str_binds_off = descs_off + len(descs_bytes)
    ram_patches_off = str_binds_off + len(binds_bytes)
    ext_slots_off = ram_patches_off + len(patches_bytes)
    view_meta_off = ext_slots_off + len(ext_slots_bytes)
    page_defs_off = view_meta_off + len(view_metas_bytes)
    ui_sids_off = page_defs_off + len(page_defs_bytes)
    str_pool_off = ui_sids_off + len(ui_sids_bytes)
    total_size = str_pool_off + len(str_pool)

    if total_size > MFDC_MAX_SIZE:
        raise MfdConfigError(
            f"Compiled MFDC binary exceeds {MFDC_MAX_SIZE} B ({total_size} B)"
        )

    body_tail = (
        can_ids_bytes
        + descs_bytes
        + binds_bytes
        + patches_bytes
        + ext_slots_bytes
        + view_metas_bytes
        + page_defs_bytes
        + ui_sids_bytes
        + str_pool
    )
    header_no_crc = MFDC_HEADER_STRUCT.pack(
        MFDC_MAGIC,
        MFDC_VERSION,
        total_size,
        0,
        ctx.flags,
        len(sorted_can_ids),
        len(ctx.descriptors),
        len(str_binds),
        len(ram_runs),
        can_ids_off,
        descs_off,
        str_binds_off,
        ram_patches_off,
        str_pool_off,
        len(ext_slots_sorted),
        0,
        ext_slots_off,
        bytes(ctx.dial_fmt),
        view_meta_off,
        len(view_metas_sorted),
        len(ui_sids_tuple),
        page_defs_off,
        ui_sids_off,
    )
    crc = zlib.crc32(header_no_crc[0x10:] + body_tail) & 0xFFFFFFFF
    header = header_no_crc[:0x0C] + struct.pack("<I", crc) + header_no_crc[0x10:]
    return CompiledMfdConfig(
        flags=ctx.flags,
        can_ids=sorted_can_ids,
        descriptors=tuple(ctx.descriptors),
        str_binds=str_binds,
        ram_runs=ram_runs,
        ram_patches=sorted_patches,
        ext_slots=ext_slots_sorted,
        str_pool=str_pool,
        dial_fmt=bytes(ctx.dial_fmt),
        binary=header + body_tail,
        string_map=dict(ctx.str_alloc.string_map),
        new_subcpu_rx_count=new_subcpu_rx,
        view_metas=view_metas_sorted,
        page_defs=page_defs_sorted,
        ui_sids=ui_sids_tuple,
    )


def compile_mfd_config_toml(toml_path: Path) -> CompiledMfdConfig:
    """Compile an 08IT custom MFD TOML file into a verified `MFDC` binary."""
    raw_doc = cast("TomlMap", tomllib.loads(toml_path.read_text(encoding="utf-8")))
    mfd_sec = cast("TomlMap", raw_doc.get("mfd", {}))
    if _int_val(mfd_sec.get("schema_version", 2)) != 2:
        raise MfdConfigError("Expected [mfd] schema_version = 2")

    default_timeout_ms = _int_val(mfd_sec.get("default_timeout_ms", 2000))
    flags = 0
    if bool(mfd_sec.get("unlock_big_meter_picker", True)):
        flags |= FLAG_UNLOCK_BIG_PICKER
    if bool(mfd_sec.get("linear_ext6_needle", True)):
        flags |= FLAG_LINEAR_EXT6
    if bool(mfd_sec.get("linear_ext8_needle", True)):
        flags |= FLAG_LINEAR_EXT8
    if bool(mfd_sec.get("strip_fuel_economy", False)):
        flags |= FLAG_STRIP_FUEL_ECO
    if bool(mfd_sec.get("enable_universal_views", True)):
        flags |= FLAG_PHASE_B_VIEWS

    signals, computeds = load_signals_and_computeds(toml_path, raw_doc, mfd_sec)
    resolved_slots, custom_slot_ids_by_name, sorted_can_ids, new_subcpu_rx = (
        resolve_slots_and_can_ids(raw_doc, mfd_sec, signals, computeds)
    )
    can_id_index = {cid: idx for idx, cid in enumerate(sorted_can_ids)}

    ctx = SlotCompileContext(
        signals=signals,
        computeds=computeds,
        can_id_index=can_id_index,
        flags=flags,
        default_timeout_ms=default_timeout_ms,
    )
    for meta, cfg, spec in resolved_slots:
        ctx.compile_slot(meta, cfg, spec)
    ctx.append_default_native_view_metas()
    _apply_custom_scenes(ctx, raw_doc, custom_slot_ids_by_name)
    page_defs_sorted, ui_sids_tuple = _compile_pages(
        ctx, raw_doc, custom_slot_ids_by_name
    )
    return _serialize_mfdc(
        ctx, sorted_can_ids, new_subcpu_rx, page_defs_sorted, ui_sids_tuple
    )

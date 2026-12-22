"""TOML signal/computed spec parsers and slot/CAN-ID resolution."""

from __future__ import annotations

import tomllib
from typing import TYPE_CHECKING, cast

from tools._mfd_config.constants import (
    COMP_OP_BY_NAME,
    COMP_OP_DV_DT,
    EXT_SLOT_MAX_ID,
    EXT_SLOT_MIN_ID,
    MAX_CAN_IDS,
    MAX_EXT_SLOTS,
    SLOT_KIND_SCALAR_INT32,
    STOCK_SUBSCRIBED_CAN_IDS,
)
from tools._mfd_config.tables import SLOT_BY_EXT_ID, SLOT_CATALOG, SlotMetadata
from tools._mfd_config.types import ComputedSpec, MfdConfigError, SignalSpec

if TYPE_CHECKING:
    from pathlib import Path

TomlMap = dict[str, object]


def _int_val(val: object) -> int:
    if isinstance(val, (int, float, str)):
        return int(val)
    raise MfdConfigError(f"Expected integer value, got {type(val).__name__}")


def _float_val(val: object) -> float:
    if isinstance(val, (int, float, str)):
        return float(val)
    raise MfdConfigError(f"Expected numeric value, got {type(val).__name__}")


def _parse_lookup_table(label: str, data: TomlMap) -> tuple[tuple[int, ...], int]:
    lookup_raw = data.get("lookup")
    lookup_default = _int_val(data.get("lookup_default", 0))
    if lookup_raw is None:
        return (), lookup_default
    if not isinstance(lookup_raw, list) or not (1 <= len(lookup_raw) <= 255):
        raise MfdConfigError(f"{label}: lookup must be a list of 1..255 u8 values")
    vals = [_int_val(v) for v in lookup_raw]
    if any(not (0 <= v <= 255) for v in vals) or not (0 <= lookup_default <= 255):
        raise MfdConfigError(
            f"{label}: lookup entries and lookup_default must be 0..255"
        )
    return tuple(vals), lookup_default


def parse_signal_dict(name: str, data: TomlMap) -> SignalSpec:
    can_id = _int_val(data["can_id"])
    if not (0x001 <= can_id <= 0x7FF):
        raise MfdConfigError(
            f"Signal {name!r}: standard 11-bit can_id required, got {can_id:#x}"
        )
    start_byte = _int_val(data.get("start_byte", 0))
    start_bit = _int_val(data.get("start_bit", 0))
    bit_length = _int_val(data["bit_length"])
    if not (0 <= start_byte <= 7 and 0 <= start_bit <= 7 and 1 <= bit_length <= 32):
        raise MfdConfigError(f"Signal {name!r}: invalid bit geometry")
    if start_bit + bit_length > 32:
        raise MfdConfigError(
            f"Signal {name!r}: start_bit + bit_length ({start_bit + bit_length}) "
            "exceeds 32-bit extractor window"
        )
    if start_byte + ((start_bit + bit_length + 7) // 8) > 8:
        raise MfdConfigError(f"Signal {name!r}: exceeds 8-byte CAN frame")
    sig_type = str(data.get("type", "U08")).upper()
    if sig_type not in {"U08", "S08", "U16", "S16", "U32", "S32"}:
        raise MfdConfigError(f"Signal {name!r}: unsupported type {sig_type!r}")
    is_signed = sig_type.startswith("S")
    if (not is_signed) and bit_length == 32:
        raise MfdConfigError(
            f"Signal {name!r}: unsigned 32-bit signals are unsupported by signed "
            "SH-4 dmuls.l (use <= 31 bits or S32)"
        )
    byte_order = str(data.get("byte_order", "big")).lower()
    if byte_order not in {"big", "little"}:
        raise MfdConfigError(f"Signal {name!r}: unsupported byte_order {byte_order!r}")
    scale = _float_val(data.get("scale", 1.0))
    offset = _float_val(data.get("offset", 0.0))
    valid_min = _float_val(data.get("valid_min", -1e6))
    valid_max = _float_val(data.get("valid_max", 1e6))
    if valid_min > valid_max:
        raise MfdConfigError(f"Signal {name!r}: valid_min > valid_max")
    lookup_tuple, lookup_default = _parse_lookup_table(f"Signal {name!r}", data)
    return SignalSpec(
        name=name,
        can_id=can_id,
        start_byte=start_byte,
        start_bit=start_bit,
        bit_length=bit_length,
        is_signed=is_signed,
        big_endian=(byte_order == "big"),
        scale=scale,
        offset=offset,
        valid_min=valid_min,
        valid_max=valid_max,
        unit=str(data.get("unit", "")),
        lookup=lookup_tuple,
        lookup_default=lookup_default,
    )


def parse_computed_dict(name: str, data: TomlMap) -> ComputedSpec:
    op = str(data["op"]).lower()
    if op not in COMP_OP_BY_NAME:
        raise MfdConfigError(
            f"Computed {name!r}: unknown op {op!r}; valid: {sorted(COMP_OP_BY_NAME)}"
        )
    op_code = COMP_OP_BY_NAME[op]
    sources_raw = data.get("sources")
    if not isinstance(sources_raw, list):
        raise MfdConfigError(
            f"Computed {name!r}: 'sources' must be a list of signal names"
        )
    sources = tuple(str(s) for s in sources_raw)
    if op_code == COMP_OP_DV_DT:
        if len(sources) != 1:
            raise MfdConfigError(f"Computed {name!r}: dv_dt expects exactly 1 source")
    elif len(sources) != 2:
        raise MfdConfigError(f"Computed {name!r}: {op} expects exactly 2 sources")
    period_ms = _int_val(data.get("period_ms", 100))
    if op_code == COMP_OP_DV_DT and not (10 <= period_ms <= 1000):
        raise MfdConfigError(
            f"Computed {name!r}: period_ms must be in 10..1000, got {period_ms}"
        )
    scale = _float_val(data.get("scale", 1.0))
    offset = _float_val(data.get("offset", 0.0))
    valid_min = _float_val(data.get("valid_min", -1e6))
    valid_max = _float_val(data.get("valid_max", 1e6))
    if valid_min > valid_max:
        raise MfdConfigError(f"Computed {name!r}: valid_min > valid_max")
    lookup_tuple, lookup_default = _parse_lookup_table(f"Computed {name!r}", data)
    return ComputedSpec(
        name=name,
        op=op,
        op_code=op_code,
        sources=sources,
        period_ms=period_ms,
        scale=scale,
        offset=offset,
        valid_min=valid_min,
        valid_max=valid_max,
        unit=str(data.get("unit", "")),
        lookup=lookup_tuple,
        lookup_default=lookup_default,
    )


def _alloc_custom_slot(slot_key: str, used_custom_ids: set[int]) -> SlotMetadata:
    for cid in range(EXT_SLOT_MIN_ID, EXT_SLOT_MAX_ID + 1):
        if cid not in used_custom_ids:
            used_custom_ids.add(cid)
            return SlotMetadata(
                name=slot_key,
                ext_id=cid + 1,
                internal_id=cid,
                slot_kind=SLOT_KIND_SCALAR_INT32,
                is_dial=True,
            )
    raise MfdConfigError(
        f"Slot {slot_key!r}: exceeded maximum {MAX_EXT_SLOTS} Stage 2 custom dial "
        f"slots (content_id {EXT_SLOT_MIN_ID}..{EXT_SLOT_MAX_ID})"
    )


def resolve_slot(
    slot_key: str,
    slot_cfg: TomlMap,
    used_custom_ids: set[int],
) -> SlotMetadata:
    if "target_content_id" in slot_cfg:
        ext_id = _int_val(slot_cfg["target_content_id"])
        if ext_id in SLOT_BY_EXT_ID:
            return SLOT_BY_EXT_ID[ext_id]
        cid = ext_id - 1
        if EXT_SLOT_MIN_ID <= cid <= EXT_SLOT_MAX_ID:
            used_custom_ids.add(cid)
            return SlotMetadata(
                name=slot_key,
                ext_id=ext_id,
                internal_id=cid,
                slot_kind=SLOT_KIND_SCALAR_INT32,
                is_dial=True,
            )
        raise MfdConfigError(
            f"Slot {slot_key!r}: unsupported target_content_id {ext_id}"
        )
    if "content_id" in slot_cfg:
        cid = _int_val(slot_cfg["content_id"])
        if not (EXT_SLOT_MIN_ID <= cid <= EXT_SLOT_MAX_ID):
            raise MfdConfigError(
                f"Slot {slot_key!r}: custom content_id must be in "
                f"{EXT_SLOT_MIN_ID}..{EXT_SLOT_MAX_ID}, got {cid}"
            )
        used_custom_ids.add(cid)
        return SlotMetadata(
            name=slot_key,
            ext_id=cid + 1,
            internal_id=cid,
            slot_kind=SLOT_KIND_SCALAR_INT32,
            is_dial=True,
        )
    if slot_key in SLOT_CATALOG:
        return SLOT_CATALOG[slot_key]
    if slot_key.startswith("ext_"):
        ext_id = int(slot_key[4:])
        if ext_id in SLOT_BY_EXT_ID:
            return SLOT_BY_EXT_ID[ext_id]
    return _alloc_custom_slot(slot_key, used_custom_ids)


def load_signals_and_computeds(
    toml_path: Path, raw_doc: TomlMap, mfd_sec: TomlMap
) -> tuple[dict[str, SignalSpec], dict[str, ComputedSpec]]:
    signals: dict[str, SignalSpec] = {}
    computeds: dict[str, ComputedSpec] = {}
    catalog_rel = mfd_sec.get("catalog")
    if catalog_rel:
        cat_path = (toml_path.parent / str(catalog_rel)).resolve()
        if not cat_path.is_file():
            raise MfdConfigError(f"Catalog file not found: {cat_path}")
        cat_doc = cast("TomlMap", tomllib.loads(cat_path.read_text(encoding="utf-8")))
        for sig_name, sig_data in cast(
            "dict[str, TomlMap]", cat_doc.get("signal", {})
        ).items():
            signals[sig_name] = parse_signal_dict(sig_name, sig_data)
        for comp_name, comp_data in cast(
            "dict[str, TomlMap]", cat_doc.get("computed", {})
        ).items():
            computeds[comp_name] = parse_computed_dict(comp_name, comp_data)

    for sig_name, sig_data in cast(
        "dict[str, TomlMap]", raw_doc.get("signal", {})
    ).items():
        signals[sig_name] = parse_signal_dict(sig_name, sig_data)
    for comp_name, comp_data in cast(
        "dict[str, TomlMap]", raw_doc.get("computed", {})
    ).items():
        computeds[comp_name] = parse_computed_dict(comp_name, comp_data)

    overlap = set(signals) & set(computeds)
    if overlap:
        raise MfdConfigError(
            f"Name(s) declared in both [signal] and [computed]: {sorted(overlap)}"
        )
    return signals, computeds


def _precollect_explicit_custom_ids(slot_table: dict[str, TomlMap]) -> set[int]:
    used_custom_ids: set[int] = set()
    for slot_key, slot_cfg in slot_table.items():
        if "content_id" in slot_cfg:
            cid = _int_val(slot_cfg["content_id"])
            if not (EXT_SLOT_MIN_ID <= cid <= EXT_SLOT_MAX_ID):
                raise MfdConfigError(
                    f"Slot {slot_key!r}: custom content_id must be in "
                    f"{EXT_SLOT_MIN_ID}..{EXT_SLOT_MAX_ID}, got {cid}"
                )
            if cid in used_custom_ids:
                raise MfdConfigError(f"Duplicate custom content_id {cid}")
            used_custom_ids.add(cid)
        elif "target_content_id" in slot_cfg:
            ext_id = _int_val(slot_cfg["target_content_id"])
            cid = ext_id - 1
            if EXT_SLOT_MIN_ID <= cid <= EXT_SLOT_MAX_ID:
                if cid in used_custom_ids:
                    raise MfdConfigError(f"Duplicate custom content_id {cid}")
                used_custom_ids.add(cid)
    return used_custom_ids


def _collect_signal_can_ids(
    sig_name: str,
    visiting: set[str],
    signals: dict[str, SignalSpec],
    computeds: dict[str, ComputedSpec],
    can_id_set: set[int],
) -> None:
    if sig_name in visiting:
        raise MfdConfigError(f"Cyclic [computed] dependency involving {sig_name!r}")
    if sig_name in signals:
        can_id_set.add(signals[sig_name].can_id)
        return
    if sig_name in computeds:
        visiting.add(sig_name)
        for dep in computeds[sig_name].sources:
            _collect_signal_can_ids(dep, visiting, signals, computeds, can_id_set)
        visiting.remove(sig_name)
        return
    raise MfdConfigError(f"Unknown signal or computed parameter {sig_name!r}")


def resolve_slots_and_can_ids(
    raw_doc: TomlMap,
    mfd_sec: TomlMap,
    signals: dict[str, SignalSpec],
    computeds: dict[str, ComputedSpec],
) -> tuple[
    list[tuple[SlotMetadata, TomlMap, SignalSpec | ComputedSpec]],
    dict[str, int],
    tuple[int, ...],
    int,
]:
    slot_table_obj = raw_doc.get("slot", {})
    if not isinstance(slot_table_obj, dict) or not slot_table_obj:
        raise MfdConfigError("Config must declare at least one [slot.<name>] mapping")
    slot_table = cast("dict[str, TomlMap]", slot_table_obj)

    can_id_set: set[int] = set()
    for cid in cast("list[object]", mfd_sec.get("preload_can_ids", [])):
        cid_int = _int_val(cid)
        if not (0x001 <= cid_int <= 0x7FF):
            raise MfdConfigError(f"Invalid preload CAN ID {cid_int:#x}")
        can_id_set.add(cid_int)

    used_custom_ids = _precollect_explicit_custom_ids(slot_table)
    resolved_slots: list[tuple[SlotMetadata, TomlMap, SignalSpec | ComputedSpec]] = []
    seen_ext_ids: set[int] = set()
    custom_slot_ids_by_name: dict[str, int] = {}

    for slot_key, slot_cfg in slot_table.items():
        meta = resolve_slot(slot_key, slot_cfg, used_custom_ids)
        if meta.ext_id in seen_ext_ids:
            raise MfdConfigError(
                f"Duplicate mapping for target_content_id {meta.ext_id}"
            )
        seen_ext_ids.add(meta.ext_id)
        if meta.internal_id >= EXT_SLOT_MIN_ID:
            custom_slot_ids_by_name[slot_key] = meta.internal_id
        sig_name = str(slot_cfg["signal"])
        _collect_signal_can_ids(sig_name, set(), signals, computeds, can_id_set)
        spec: SignalSpec | ComputedSpec = (
            signals[sig_name] if sig_name in signals else computeds[sig_name]
        )
        resolved_slots.append((meta, slot_cfg, spec))

    sorted_can_ids = tuple(sorted(can_id_set))
    if len(sorted_can_ids) > MAX_CAN_IDS:
        raise MfdConfigError(
            f"Too many unique CAN IDs ({len(sorted_can_ids)} > {MAX_CAN_IDS})"
        )
    new_subcpu_rx = sum(
        1 for cid in sorted_can_ids if cid not in STOCK_SUBSCRIBED_CAN_IDS
    )
    base_max_rx = 12 if bool(mfd_sec.get("allow_hvac0_12_rx_slots", False)) else 10
    dead_r35_bonus = 4 if bool(mfd_sec.get("free_dead_r35_can_ids", False)) else 0
    max_new_rx = base_max_rx + dead_r35_bonus
    if new_subcpu_rx > max_new_rx:
        raise MfdConfigError(
            f"Config requires {new_subcpu_rx} new Sub-CPU AFCAN0 RX slots "
            f"(safe limit is {max_new_rx}; set free_dead_r35_can_ids=true when using Phase A APP.BIN)"
        )
    return resolved_slots, custom_slot_ids_by_name, sorted_can_ids, new_subcpu_rx

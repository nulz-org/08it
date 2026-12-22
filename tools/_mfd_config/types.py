"""Core types, math helpers, fixed-point evaluator, and TOML table resolver."""

from __future__ import annotations

from dataclasses import dataclass
import struct
import tomllib
from typing import TYPE_CHECKING

from tools._mfd_config.constants import (
    DESC_FLAG_BIG_ENDIAN,
    DESC_FLAG_SIGNED,
    SLOT_KIND_GFORCE_RING_F32,
    WHITELISTED_RAM_RANGES,
)
from tools._mfd_config.tables import SLOT_CATALOG

if TYPE_CHECKING:
    from pathlib import Path


class MfdConfigError(ValueError):
    """Raised when an 08IT custom MFD TOML or binary config is invalid."""


def is_whitelisted_ram_va(va: int) -> bool:
    if va & 3:
        return False
    return any(lo <= va < hi for lo, hi in WHITELISTED_RAM_RANGES)


def choose_fixed_point_scale(
    scale: float,
    raw_min: int,
    raw_max: int,
    offset_out: int = 0,
) -> tuple[int, int]:
    """Select (scale_fp, rshift) maximizing precision without overflowing s32 or s64."""
    if scale == 0.0:
        if abs(offset_out) > 0x7FFFFFFE:
            raise MfdConfigError(f"Offset {offset_out} overflows s32")
        return 0, 0
    max_raw = max(abs(raw_min), abs(raw_max), 1)
    for rshift in range(28, -1, -1):
        fp = round(scale * (1 << rshift))
        if -0x7FFFFFFF <= fp <= 0x7FFFFFFF:
            bias = (1 << (rshift - 1)) if rshift > 0 else 0
            max_prod = abs(fp) * max_raw + bias
            if max_prod < (1 << 62):
                max_shifted = (max_prod >> rshift) + abs(offset_out)
                if max_shifted <= 0x7FFFFFFE:
                    return fp, rshift
    raise MfdConfigError(
        f"Scale {scale} (raw [{raw_min}, {raw_max}], offset {offset_out}) "
        "cannot fit safely in s32 fixed-point"
    )


def f32_to_u32(val: float) -> int:
    return int(struct.unpack("<I", struct.pack("<f", float(val)))[0])


def q16_to_f32_bits(q16_val: int) -> int:
    """Exact bit-for-bit integer Q16 -> IEEE-754 float32 conversion matching SH-4 asm."""
    if q16_val == 0:
        return 0
    sign = 0x80000000 if q16_val < 0 else 0
    mag = min(-q16_val if q16_val < 0 else q16_val, 0x7FFFFFFF)
    msb = mag.bit_length() - 1
    exp = (127 - 16) + msb
    mant = (
        (mag >> (msb - 23)) & 0x7FFFFF if msb > 23 else (mag << (23 - msb)) & 0x7FFFFF
    )
    return sign | ((exp & 0xFF) << 23) | mant


def extract_signal_raw(  # noqa: PLR0913
    payload: bytes,
    *,
    start_byte: int,
    start_bit: int,
    bit_length: int,
    is_signed: bool,
    big_endian: bool,
) -> int:
    """Extract raw integer matching the exact SH-4 runtime bit extractor."""
    if start_byte + ((start_bit + bit_length + 7) // 8) > len(payload):
        raise MfdConfigError("CAN payload shorter than descriptor bit field")
    byte_count = (start_bit + bit_length + 7) // 8
    raw = 0
    if big_endian:
        for i in range(byte_count):
            raw = (raw << 8) | payload[start_byte + i]
        shift = byte_count * 8 - start_bit - bit_length
        raw = (raw >> shift) & ((1 << bit_length) - 1)
    else:
        for i in range(byte_count):
            raw |= payload[start_byte + i] << (8 * i)
        raw = (raw >> start_bit) & ((1 << bit_length) - 1)
    if is_signed and bit_length < 32 and (raw & (1 << (bit_length - 1))):
        raw -= 1 << bit_length
    elif is_signed and bit_length == 32 and raw >= 0x80000000:
        raw -= 0x100000000
    return raw


@dataclass(frozen=True)
class SignalSpec:
    name: str
    can_id: int
    start_byte: int
    start_bit: int
    bit_length: int
    is_signed: bool
    big_endian: bool
    scale: float
    offset: float
    valid_min: float
    valid_max: float
    unit: str
    lookup: tuple[int, ...] = ()
    lookup_default: int = 0


@dataclass(frozen=True)
class ComputedSpec:
    name: str
    op: str
    op_code: int
    sources: tuple[str, ...]
    period_ms: int
    scale: float
    offset: float
    valid_min: float
    valid_max: float
    unit: str
    lookup: tuple[int, ...] = ()
    lookup_default: int = 0


@dataclass(frozen=True)
class CompiledDescriptor:
    can_id: int
    can_id_idx: int
    start_byte: int
    start_bit: int
    bit_length: int
    flags: int
    target_ext_id: int
    slot_kind: int
    rshift: int
    ring_idx: int
    timeout_ticks: int
    scale_fp: int
    offset_out: int
    valid_min: int
    valid_max: int
    clamp_min: int
    clamp_max: int
    reserved: int = 0


@dataclass(frozen=True)
class CompiledExtSlot:
    name: str
    content_id: int
    picker_str_id: int
    short_str_id: int
    slot_flags: int
    scale: tuple[float, ...]
    res: tuple[int, ...]


@dataclass(frozen=True)
class CompiledViewMeta:
    name: str
    content_id: int
    fmt: int
    capabilities: int
    flags: int
    title_sid: int
    unit_sid: int
    min_val: int
    max_val: int
    warn_low: int
    warn_high: int
    picker_sid: int
    min_sid: int = 0
    mid_sid: int = 0
    max_sid: int = 0


@dataclass(frozen=True)
class CompiledPageDef:
    scene_id: int
    cids: tuple[int, ...]
    views: tuple[int, ...]
    layout_kind: int


@dataclass(frozen=True)
class CompiledMfdConfig:
    flags: int
    can_ids: tuple[int, ...]
    descriptors: tuple[CompiledDescriptor, ...]
    str_binds: tuple[tuple[int, int], ...]
    ram_runs: tuple[tuple[int, tuple[int, ...]], ...]
    ram_patches: tuple[tuple[int, int], ...]
    ext_slots: tuple[CompiledExtSlot, ...]
    str_pool: bytes
    dial_fmt: bytes
    binary: bytes
    string_map: dict[int, bytes]
    new_subcpu_rx_count: int
    view_metas: tuple[CompiledViewMeta, ...] = ()
    page_defs: tuple[CompiledPageDef, ...] = ()
    ui_sids: tuple[int, ...] = ()


def evaluate_descriptor_fixed_point(
    desc: CompiledDescriptor, payload: bytes
) -> tuple[bool, int]:
    """Exact Python reference for SH-4 descriptor decoding & Q16/int32 math."""
    raw = extract_signal_raw(
        payload,
        start_byte=desc.start_byte,
        start_bit=desc.start_bit,
        bit_length=desc.bit_length,
        is_signed=bool(desc.flags & DESC_FLAG_SIGNED),
        big_endian=bool(desc.flags & DESC_FLAG_BIG_ENDIAN),
    )
    prod = raw * desc.scale_fp
    if desc.rshift > 0:
        bias = 1 << (desc.rshift - 1)
        val = ((prod + bias) >> desc.rshift) + desc.offset_out
    else:
        val = prod + desc.offset_out
    if val < desc.valid_min or val > desc.valid_max:
        return False, 0
    val = max(desc.clamp_min, min(val, desc.clamp_max))
    if desc.slot_kind == SLOT_KIND_GFORCE_RING_F32:
        return True, q16_to_f32_bits(val)
    return True, val


def resolve_toml_tables(toml_path: Path) -> tuple[tuple[int, ...], ...]:
    """Resolve optional [tables] table_1..table_4 slot names to 4x6 internal content_id tuples."""
    raw = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    slot_map: dict[str, int] = {k: v.internal_id for k, v in SLOT_CATALOG.items()}
    for name, scfg in raw.get("slot", {}).items():
        if isinstance(scfg, dict) and "content_id" in scfg:
            slot_map[name] = int(scfg["content_id"])
    tables_cfg = raw.get("tables", {})
    out: list[tuple[int, ...]] = []
    for idx in range(1, 5):
        names = tables_cfg.get(f"table_{idx}", [])
        if len(names) > 6:
            raise ValueError(f"tables.table_{idx} exceeds 6 rows ({len(names)})")
        row_cids: list[int] = []
        for sname in names:
            if sname not in slot_map:
                raise ValueError(
                    f"tables.table_{idx} references unknown slot {sname!r}"
                )
            row_cids.append(slot_map[sname])
        while len(row_cids) < 6:
            row_cids.append(0)
        out.append(tuple(row_cids))
    return tuple(out)

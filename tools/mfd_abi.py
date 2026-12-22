"""Canonical loader and invariant checker for defs/mfd-abi.toml."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
ABI_PATH = ROOT / "defs" / "mfd-abi.toml"


class AbiError(Exception):
    """Violation of a memory-map, alignment, headroom, or SID invariant."""


@dataclass(frozen=True)
class CaveRegion:
    name: str
    start_va: int
    end_va: int
    description: str

    @property
    def size(self) -> int:
        return self.end_va - self.start_va


@dataclass(frozen=True)
class SlotRegion:
    name: str
    cave: str
    start_va: int
    size: int
    min_headroom: int
    kind: str

    @property
    def end_va(self) -> int:
        return self.start_va + self.size


def load_abi(path: Path = ABI_PATH) -> dict[str, Any]:
    with path.open("rb") as stream:
        return tomllib.load(stream)


def _validate_caves(
    doc: dict[str, Any], base_va: int, bss_start: int
) -> dict[str, CaveRegion]:
    caves: dict[str, CaveRegion] = {}
    for name, cfg in doc["caves"].items():
        start = int(cfg["start_va"])
        end = int(cfg["end_va"])
        if start >= end:
            raise AbiError(f"cave {name!r}: invalid range {start:#x}..{end:#x}")
        if start < base_va or end > bss_start:
            raise AbiError(
                f"cave {name!r}: {start:#x}..{end:#x} outside APP.BIN [{base_va:#x}..{bss_start:#x}]"
            )
        caves[name] = CaveRegion(name, start, end, str(cfg.get("description", "")))

    sorted_caves = sorted(caves.values(), key=lambda c: c.start_va)
    for prev, curr in pairwise(sorted_caves):
        if prev.end_va > curr.start_va:
            raise AbiError(
                f"caves {prev.name!r} ({prev.end_va:#x}) and {curr.name!r} ({curr.start_va:#x}) overlap"
            )
    return caves


def _validate_slots(
    doc: dict[str, Any], caves: dict[str, CaveRegion]
) -> dict[str, SlotRegion]:
    slots: dict[str, SlotRegion] = {}
    for name, cfg in doc["slots"].items():
        cave_name = str(cfg["cave"])
        if cave_name not in caves:
            raise AbiError(f"slot {name!r}: unknown cave {cave_name!r}")
        start = int(cfg["start_va"])
        size = int(cfg["size"])
        min_hr = int(cfg.get("min_headroom", 0))
        kind = str(cfg["kind"])
        if size <= 0 or (start & 0x3) != 0 or (size & 0x3) != 0:
            raise AbiError(f"slot {name!r}: must be 4-byte aligned with positive size")
        cave = caves[cave_name]
        if start < cave.start_va or start + size > cave.end_va:
            raise AbiError(
                f"slot {name!r} ({start:#x}..{start + size:#x}) exceeds cave "
                f"{cave_name!r} ({cave.start_va:#x}..{cave.end_va:#x})"
            )
        slots[name] = SlotRegion(name, cave_name, start, size, min_hr, kind)

    sorted_slots = sorted(slots.values(), key=lambda s: s.start_va)
    for prev, curr in pairwise(sorted_slots):
        if prev.end_va > curr.start_va:
            raise AbiError(
                f"slots {prev.name!r} ({prev.end_va:#x}) and {curr.name!r} ({curr.start_va:#x}) overlap"
            )
    return slots


def _validate_plugins(doc: dict[str, Any], slots: dict[str, SlotRegion]) -> None:
    seen_magics: set[int] = set()
    seen_orders: set[int] = set()
    for pname, pcfg in doc["plugins"].items():
        magic = int(pcfg["magic"])
        order = int(pcfg["install_order"])
        code_va = int(pcfg["code_va"])
        state_va = int(pcfg["state_va"])
        if magic in seen_magics:
            raise AbiError(f"duplicate plugin magic {magic:#x} for {pname!r}")
        seen_magics.add(magic)
        if order in seen_orders:
            raise AbiError(f"duplicate plugin install_order {order} for {pname!r}")
        seen_orders.add(order)
        code_slot = slots.get(f"{pname}_code")
        state_slot = slots.get(f"{pname}_state")
        if code_slot is None or code_slot.start_va != code_va:
            raise AbiError(
                f"plugin {pname!r}: code_va {code_va:#x} mismatches slot {pname}_code"
            )
        if state_slot is None or state_slot.start_va != state_va:
            raise AbiError(
                f"plugin {pname!r}: state_va {state_va:#x} mismatches slot {pname}_state"
            )


def _validate_ui_sids(doc: dict[str, Any]) -> dict[int, str]:
    seen_sids: dict[int, str] = {}
    for sname, sid in doc["ui_sids"].items():
        sid_int = int(sid)
        if sid_int in seen_sids:
            raise AbiError(
                f"duplicate UI SID {sid_int:#x}: {seen_sids[sid_int]!r} and {sname!r}"
            )
        if not (0x5F00 <= sid_int <= 0x5FFF):
            raise AbiError(f"UI SID {sname!r}={sid_int:#x} outside [0x5F00..0x5FFF]")
        seen_sids[sid_int] = sname
    return seen_sids


def _validate_heap_buf(doc: dict[str, Any]) -> None:
    hb = doc["heap_buf"]
    hb_total = int(hb["total_size"])
    for k, v in hb.items():
        if k == "total_size":
            continue
        off = int(v)
        if off < 0 or off >= hb_total:
            raise AbiError(f"heap_buf.{k} ({off:#x}) outside [0..{hb_total:#x})")


def validate_abi(path: Path = ABI_PATH) -> dict[str, int]:
    """Validate zero overlaps, cave containment, alignment, and unique SIDs."""
    doc = load_abi(path)
    app = doc["app_image"]
    base_va = int(app["base_va"])
    bss_start = int(app["bss_start_va"])

    caves = _validate_caves(doc, base_va, bss_start)
    slots = _validate_slots(doc, caves)
    _validate_plugins(doc, slots)
    seen_sids = _validate_ui_sids(doc)
    _validate_heap_buf(doc)

    return {
        "abi_version": int(doc["abi_version"]),
        "cave_count": len(caves),
        "slot_count": len(slots),
        "plugin_count": len(doc["plugins"]),
        "sid_count": len(seen_sids),
        "total_cave_bytes": sum(c.size for c in caves.values()),
        "total_allocated_slot_bytes": sum(s.size for s in slots.values()),
    }


ABI = load_abi()

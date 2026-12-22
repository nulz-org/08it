"""APP.BIN header parsing and SH-4 masked-opcode signature extraction/search."""

from __future__ import annotations

from array import array
from dataclasses import dataclass
import hashlib
import json
import re
import struct
import sys
from typing import TYPE_CHECKING, Any

from tools._resolve_target.catalog import (
    CORE_FUNCTIONS,
    FUNCTION_RULES,
    GLOBAL_RULES,
    MASK32,
    RUNTIME_BASE,
    SCHEMA_VERSION,
    SFL1_PRIMITIVES,
    SIGNATURE_EXTRACT_OVERRIDES,
    SIGNATURES_PATH,
    X2J92044_SHA256,
)

if TYPE_CHECKING:
    from pathlib import Path


class ResolverError(ValueError):
    """Raised when an APP.BIN image or target map fails validation."""


@dataclass(frozen=True)
class AppHeader:
    release: str
    family: str
    firmware_id: str
    internal_name: str
    build_date: str
    build_timestamp: str
    size_bytes: int
    sha256: str
    trailing_checksum_valid: bool
    runtime_base: int
    entry_va: int
    text_start: int
    text_end: int
    data_start: int
    data_end: int
    bss_start: int
    bss_end: int


def _read_cstr(data: bytes, offset: int, limit: int = 32) -> str:
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("ascii", errors="replace").strip()


def compute_trailing_checksum_valid(data: bytes) -> bool:
    """Fast end-around-carry 32-bit word sum matching native 08IT APP.BIN."""
    if len(data) < 8 or (len(data) % 4) != 0:
        return False
    words = array("I")
    words.frombytes(data[:-4])
    if sys.byteorder != "little":
        words.byteswap()
    total = sum(words)
    while total > MASK32:
        total = (total & MASK32) + (total >> 32)
    stored = struct.unpack_from("<I", data, len(data) - 4)[0]
    return ((total + stored) & MASK32) == 0


def parse_app_header(data: bytes) -> AppHeader:
    """Parse 08IT APP.BIN header fields and verify structural sanity."""
    if len(data) < 0x320:
        raise ResolverError(f"APP image too small ({len(data)} bytes)")
    words = struct.unpack_from("<10I", data, 0)
    entry_va = words[1]
    text_start, text_end = words[4], words[5]
    data_start, data_end = words[6], words[7]
    bss_start, bss_end = words[8], words[9]

    if text_start != RUNTIME_BASE:
        raise ResolverError(
            f"unexpected text_start 0x{text_start:08X} (expected 0x{RUNTIME_BASE:08X})"
        )
    if not (text_start < text_end <= data_start < data_end <= bss_start < bss_end):
        raise ResolverError(
            f"invalid section layout: text=[0x{text_start:08X}..0x{text_end:08X}), "
            f"data=[0x{data_start:08X}..0x{data_end:08X}), "
            f"bss=[0x{bss_start:08X}..0x{bss_end:08X})"
        )

    family = _read_cstr(data, 0x110, 16)
    release = _read_cstr(data, 0x160, 32) or _read_cstr(data, 0xDC, 20)
    if not family or not release:
        raise ResolverError("missing family (+0x110) or release (+0x160) string")

    return AppHeader(
        release=release,
        family=family,
        firmware_id=_read_cstr(data, 0x120, 32),
        internal_name=_read_cstr(data, 0x90, 12),
        build_date=_read_cstr(data, 0x1A0, 16),
        build_timestamp=_read_cstr(data, 0xC4, 24),
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        trailing_checksum_valid=compute_trailing_checksum_valid(data),
        runtime_base=RUNTIME_BASE,
        entry_va=entry_va,
        text_start=text_start,
        text_end=text_end,
        data_start=data_start,
        data_end=data_end,
        bss_start=bss_start,
        bss_end=bss_end,
    )


def mask_sh4_opcode(op: int, *, mask_cond: bool = False) -> tuple[int, int]:
    """Return (masked_value, mask) for one 16-bit SH-4 opcode."""
    hi = op & 0xF000
    if hi in (0xD000, 0x9000):  # mov.l / mov.w @(disp8,pc),Rn
        return op & 0xFF00, 0xFF00
    if (op & 0xFF00) == 0xC700:  # mova @(disp8,pc),r0
        return op & 0xFF00, 0xFF00
    if hi in (0xA000, 0xB000):  # bra / bsr disp12
        return op & 0xF000, 0xF000
    if mask_cond and (op & 0xFF00) in (0x8900, 0x8B00, 0x8D00, 0x8F00):
        return op & 0xFF00, 0xFF00
    return op, 0xFFFF


def extract_sh4_signature(
    data: bytes,
    va: int,
    *,
    max_insns: int = 40,
    mask_cond: bool = False,
) -> list[list[int]]:
    """Extract a masked SH-4 opcode signature stopping before braf/pools/rts."""
    off = va - RUNTIME_BASE
    sig: list[list[int]] = []
    min_pool_va: int | None = None
    for i in range(max_insns):
        pc = va + i * 2
        if min_pool_va is not None and pc >= min_pool_va:
            break
        op = struct.unpack_from("<H", data, off + i * 2)[0]
        if (op & 0xF0FF) == 0x0023:  # Stop before braf Rn jump tables
            break
        if (op & 0xF000) == 0xD000:
            lit = ((pc + 4) & ~3) + (op & 0xFF) * 4
            if lit > pc and (min_pool_va is None or lit < min_pool_va):
                min_pool_va = lit
        elif (op & 0xF000) == 0x9000:
            lit = pc + 4 + (op & 0xFF) * 2
            if lit > pc and (min_pool_va is None or lit < min_pool_va):
                min_pool_va = lit
        val, mask = mask_sh4_opcode(op, mask_cond=mask_cond)
        sig.append([val, mask])
        if op == 0x000B and i + 1 < max_insns:  # rts + delay slot
            op2 = struct.unpack_from("<H", data, off + (i + 1) * 2)[0]
            v2, m2 = mask_sh4_opcode(op2, mask_cond=mask_cond)
            sig.append([v2, m2])
            break
    return sig


def _sig_longest_exact_run(sig: list[list[int]]) -> tuple[int, bytes]:
    """Find the longest contiguous byte run of fully-exact (0xFFFF) opcodes."""
    best_off = -1
    best_bytes = b""
    cur_off = -1
    cur = bytearray()
    for idx, (val, mask) in enumerate(sig):
        if mask == 0xFFFF:
            if cur_off < 0:
                cur_off = idx * 2
            cur.append(val & 0xFF)
            cur.append((val >> 8) & 0xFF)
        else:
            if len(cur) > len(best_bytes):
                best_off = cur_off
                best_bytes = bytes(cur)
            cur_off = -1
            cur.clear()
    if len(cur) > len(best_bytes):
        best_off = cur_off
        best_bytes = bytes(cur)
    return best_off, best_bytes


def _compile_sig_regex(sig: list[list[int]]) -> re.Pattern[bytes]:
    parts: list[bytes] = []
    for val, mask in sig:
        lo, hi = val & 0xFF, (val >> 8) & 0xFF
        mlo, mhi = mask & 0xFF, (mask >> 8) & 0xFF
        parts.append(re.escape(bytes([lo])) if mlo == 0xFF else b".")
        if mhi == 0xFF:
            parts.append(re.escape(bytes([hi])))
        elif mhi == 0xF0:
            parts.append(
                b"["
                + re.escape(bytes([hi]))
                + b"-"
                + re.escape(bytes([hi | 0x0F]))
                + b"]"
            )
        else:
            parts.append(b".")
    return re.compile(b"".join(parts), re.DOTALL)


def _match_sig_at(buf: bytes, start: int, sig: list[list[int]]) -> bool:
    if start < 0 or start + len(sig) * 2 > len(buf):
        return False
    for idx, (val, mask) in enumerate(sig):
        op = struct.unpack_from("<H", buf, start + idx * 2)[0]
        if (op & mask) != val:
            return False
    return True


def search_signature(text: bytes, sig: list[list[int]]) -> list[int]:
    """Return sorted matching even-aligned VAs in .text for a masked signature."""
    if not sig:
        return []
    anchor_off, anchor = _sig_longest_exact_run(sig)
    if len(anchor) >= 4:
        hits: list[int] = []
        pos = 0
        end = len(text)
        while pos < end:
            idx = text.find(anchor, pos)
            if idx < 0:
                break
            start = idx - anchor_off
            if (start & 1) == 0 and _match_sig_at(text, start, sig):
                hits.append(RUNTIME_BASE + start)
            pos = idx + 1
        return hits

    rx = _compile_sig_regex(sig)
    return [RUNTIME_BASE + m.start() for m in rx.finditer(text) if (m.start() & 1) == 0]


def collect_literal_pool_values(
    data: bytes,
    hdr: AppHeader,
    fn_va: int,
    scan_size: int,
) -> list[int]:
    """Return unique u32 values loaded via mov.l @(disp,pc) within fn_va..+scan_size."""
    out: list[int] = []
    seen: set[int] = set()
    end_va = min(fn_va + scan_size, hdr.text_end)
    max_file_va = RUNTIME_BASE + len(data) - 4
    for pc in range(fn_va, end_va, 2):
        op = struct.unpack_from("<H", data, pc - RUNTIME_BASE)[0]
        if (op & 0xF000) == 0xD000:
            lit_va = ((pc + 4) & ~3) + (op & 0xFF) * 4
            if RUNTIME_BASE <= lit_va <= max_file_va:
                val = struct.unpack_from("<I", data, lit_va - RUNTIME_BASE)[0]
                if val not in seen:
                    seen.add(val)
                    out.append(val)
    return out


def in_section(hdr: AppHeader, va: int, section: str) -> bool:
    if section == "text":
        return hdr.text_start <= va < hdr.text_end
    if section == "data":
        return hdr.data_start <= va < hdr.data_end
    if section == "bss":
        return hdr.bss_start <= va < hdr.bss_end
    if section == "ram":
        return hdr.data_start <= va < hdr.bss_end
    raise ResolverError(f"unknown section {section!r}")


def build_signatures_from_reference(ref_path: Path) -> dict[str, Any]:
    """Extract self-contained signature database from reference X2J92044 APP.BIN."""
    data = ref_path.read_bytes()
    hdr = parse_app_header(data)
    if hdr.release != "X2J92044" or hdr.sha256 != X2J92044_SHA256:
        raise ResolverError(
            f"reference image must be X2J92044 ({X2J92044_SHA256}), "
            f"got {hdr.release} ({hdr.sha256})"
        )

    all_funcs: dict[str, tuple[str, int]] = {}
    for name, va in SFL1_PRIMITIVES.items():
        all_funcs[name] = ("sfl1_primitives", va)
    for name, va in CORE_FUNCTIONS.items():
        all_funcs[name] = ("functions", va)

    func_entries: dict[str, Any] = {}
    for name, (category, va) in all_funcs.items():
        ov = SIGNATURE_EXTRACT_OVERRIDES.get(name, {})
        max_insns = int(ov.get("max_insns", 40))
        mask_cond = bool(ov.get("mask_cond", False))
        sig = extract_sh4_signature(data, va, max_insns=max_insns, mask_cond=mask_cond)
        entry: dict[str, Any] = {
            "category": category,
            "ref_va": f"0x{va:08X}",
            "sig": sig,
        }
        if name in FUNCTION_RULES:
            entry["rule"] = FUNCTION_RULES[name]
        func_entries[name] = entry

    return {
        "schema_version": SCHEMA_VERSION,
        "reference_release": hdr.release,
        "reference_sha256": hdr.sha256,
        "functions": func_entries,
        "globals": GLOBAL_RULES,
    }


def load_signatures(path: Path = SIGNATURES_PATH) -> dict[str, Any]:
    """Load compact signature database from defs/targets/signatures.json."""
    return json.loads(path.read_text(encoding="utf-8"))

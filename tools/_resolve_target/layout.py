"""Structural layout and static code-cave auto-detection for 08IT APP.BIN."""

from __future__ import annotations

import struct
from typing import Any

from tools._resolve_target.catalog import RUNTIME_BASE
from tools._resolve_target.signatures import AppHeader, ResolverError


def detect_stage0_nop_cave(data: bytes, hdr: AppHeader) -> dict[str, int]:
    nop384 = b"\x09\x00" * 192
    text = data[: hdr.text_end - RUNTIME_BASE]
    hits: list[tuple[int, int]] = []
    pos = 0
    while True:
        idx = text.find(nop384, pos)
        if idx < 0:
            break
        end = idx + len(nop384)
        while end + 2 <= len(text) and text[end : end + 2] == b"\x09\x00":
            end += 2
        hits.append((RUNTIME_BASE + idx, end - idx))
        pos = end
    if len(hits) != 1:
        raise ResolverError(
            f"expected 1 stage0 384-byte NOP cave, found {len(hits)}: {hits}"
        )
    start_va, size = hits[0]
    return {"start_va": start_va, "end_va": start_va + size, "size_bytes": size}


def _parse_lang_table(
    data: bytes, hdr: AppHeader, select_lang_va: int
) -> list[tuple[int, int, int, int, int, int, int]]:
    """Parse 24-byte language descriptors loaded by HMI_LANG_selectLanguage."""
    lang_tbl_va: int | None = None
    for pc in range(select_lang_va, select_lang_va + 0x40, 2):
        op = struct.unpack_from("<H", data, pc - RUNTIME_BASE)[0]
        if (op & 0xF000) == 0xD000:
            lv = ((pc + 4) & ~3) + (op & 0xFF) * 4
            lang_tbl_va = struct.unpack_from("<I", data, lv - RUNTIME_BASE)[0]
            break
    if lang_tbl_va is None:
        raise ResolverError(
            "could not locate language table in HMI_LANG_selectLanguage"
        )
    full: list[tuple[int, int, int, int, int, int, int]] = []
    va = lang_tbl_va
    while va + 24 <= hdr.data_end:
        lid, p1, p2, p3, ptr_tbl, meta = struct.unpack_from(
            "<6I", data, va - RUNTIME_BASE
        )
        if lid == 0:
            break
        full.append((va, lid, p1, p2, p3, ptr_tbl, meta))
        va += 24
    return full


def detect_index_caves(
    data: bytes, hdr: AppHeader, select_lang_va: int
) -> tuple[dict[str, int], dict[str, int], int]:
    """Locate reclaimed debug INDEX (lid=0x58) string pool & pointer table."""
    entries = _parse_lang_table(data, hdr, select_lang_va)
    if not entries:
        raise ResolverError("empty HMI language descriptor table")
    ui_string_table_va = entries[0][5]
    idx_entries = [e for e in entries if e[1] == 0x58]
    if len(idx_entries) != 1:
        raise ResolverError(
            f"expected 1 INDEX (0x58) language entry, found {len(idx_entries)}"
        )
    desc_va, _lid, _p1, _p2, p3, ptr_tbl, meta = idx_entries[0]

    str_start = p3 + 4
    str_end = meta
    if not (hdr.text_start <= str_start < str_end < hdr.data_end):
        raise ResolverError(
            f"invalid INDEX str_pool bounds 0x{str_start:08X}..0x{str_end:08X}"
        )

    slots = 0
    while ptr_tbl + (slots + 1) * 4 <= hdr.data_end:
        val = struct.unpack_from("<I", data, ptr_tbl - RUNTIME_BASE + slots * 4)[0]
        if (str_start <= val < str_end) or val == 0:
            slots += 1
        else:
            break
    ptr_size = slots * 4
    if ptr_size < 0x10000:
        raise ResolverError(f"unexpectedly small INDEX ptr_table ({ptr_size} bytes)")

    return (
        {
            "start_va": str_start,
            "end_va": str_end,
            "size_bytes": str_end - str_start,
            "lang_desc_va": desc_va,
        },
        {
            "start_va": ptr_tbl,
            "end_va": ptr_tbl + ptr_size,
            "size_bytes": ptr_size,
        },
        ui_string_table_va,
    )


def detect_vmenu_tts_tail(data: bytes, hdr: AppHeader) -> dict[str, Any]:
    """Detect proven-free zero tail of VMENU TTS table (present in JDM X2J, absent in EU)."""
    beep_off = data.find(b" <Beep>\x00", hdr.data_start - RUNTIME_BASE)
    if beep_off < 0:
        return {"present": False, "size_bytes": 0}
    scan_end = min(len(data), beep_off + 0x80000)
    best_off = 0
    best_len = 0
    pos = beep_off
    while pos + 4 <= scan_end:
        if data[pos : pos + 4] == b"\x00\x00\x00\x00":
            end = pos
            while end < scan_end and data[end] == 0:
                end += 1
            if end - pos > best_len:
                best_off = pos
                best_len = end - pos
            pos = end
        else:
            pos += 4
    if best_len < 0x10000:
        return {"present": False, "size_bytes": 0}
    raw_start = RUNTIME_BASE + best_off
    raw_end = RUNTIME_BASE + best_off + best_len
    aligned_start = (raw_start + 0xFF) & ~0xFF
    aligned_end = raw_end & ~0x1F
    return {
        "present": True,
        "start_va": aligned_start,
        "end_va": aligned_end,
        "size_bytes": aligned_end - aligned_start,
    }


def _detect_input_slots_from_code(data: bytes, rm_va: int | None) -> int | None:
    if rm_va is None:
        return None
    for pc in range(rm_va, rm_va + 0x60, 2):
        op = struct.unpack_from("<H", data, pc - RUNTIME_BASE)[0]
        if (op & 0xFF00) == 0xE100:  # mov #imm,r1
            imm = op & 0xFF
            if 20 <= imm <= 60:
                return imm + 3
    return None


def _detect_input_slots_from_table(data: bytes, ivt_va: int | None) -> int | None:
    if ivt_va is None:
        return None
    for slot in range(1, 64):
        w0, w1, w2 = struct.unpack_from("<3I", data, ivt_va - RUNTIME_BASE + slot * 12)
        if (w0, w1, w2) == (0, 2, 1):
            return slot
    return None


def _detect_input_value_slots(
    data: bytes,
    resolved_funcs: dict[str, int],
    resolved_globals: dict[str, int],
) -> int:
    input_slots_code = _detect_input_slots_from_code(
        data, resolved_funcs.get("MFD_HMI_retrieveMetric")
    )
    input_slots_data = _detect_input_slots_from_table(
        data, resolved_globals.get("INPUT_VALUE_TABLE")
    )
    if input_slots_code is not None and input_slots_data is not None:
        if input_slots_code != input_slots_data:
            raise ResolverError(
                f"input_value_slots mismatch: code={input_slots_code}, data={input_slots_data}"
            )
        return input_slots_code
    if input_slots_data is not None:
        return input_slots_data
    if input_slots_code is not None:
        return input_slots_code
    raise ResolverError("could not auto-detect input_value_slots")


def _detect_mtrinfo_size(data: bytes, resolved_funcs: dict[str, int]) -> int:
    save_va = resolved_funcs.get("HMI_saveMeterInfo")
    if save_va is not None:
        for pc in range(save_va, save_va + 0x48, 2):
            op = struct.unpack_from("<H", data, pc - RUNTIME_BASE)[0]
            if (op & 0xFF00) == 0xE100:  # mov #imm,r1
                imm = op & 0xFF
                if 100 <= imm <= 127:
                    return imm
            elif (op & 0xFF00) == 0x9100:  # mov.w @(disp,pc),r1
                lv = pc + 4 + (op & 0xFF) * 2
                val = struct.unpack_from("<H", data, lv - RUNTIME_BASE)[0]
                if 100 <= val <= 512:
                    return val
    raise ResolverError("could not auto-detect mtrinfo_size_bytes")


def _detect_scene_count(data: bytes, resolved_funcs: dict[str, int]) -> int:
    rest_va = resolved_funcs.get("HMI_restoreMeterInfo")
    if rest_va is not None:
        for pc in range(rest_va, rest_va + 0x90, 2):
            op0, op1 = struct.unpack_from("<HH", data, pc - RUNTIME_BASE)
            if (op0 & 0xFF00) == 0xE500 and (op1 & 0xFF00) == 0xE100:
                n0, n1 = op0 & 0xFF, op1 & 0xFF
                if n0 == n1 and 8 <= n0 <= 24:
                    return n0
    raise ResolverError("could not auto-detect scene_count")


def _detect_gps_offset(data: bytes, resolved_funcs: dict[str, int]) -> int:
    tlog_va = resolved_funcs.get("HDLMFD_CollectTlogSample")
    if tlog_va is not None:
        for pc in range(tlog_va, tlog_va + 0x1A0, 2):
            op = struct.unpack_from("<H", data, pc - RUNTIME_BASE)[0]
            if (op & 0xFF00) == 0x9000:  # mov.w @(disp,pc),r0
                lv = pc + 4 + (op & 0xFF) * 2
                val = struct.unpack_from("<H", data, lv - RUNTIME_BASE)[0]
                if 0x70 <= val <= 0xC0 and (val & 3) == 0:
                    return val + 8
    raise ResolverError("could not auto-detect hdlmfd_curr_gps_offset")


def detect_layout(
    data: bytes,
    hdr: AppHeader,
    resolved_funcs: dict[str, int],
    resolved_globals: dict[str, int],
) -> dict[str, int]:
    """Auto-detect MFD structural layout parameters directly from firmware bytes."""
    return {
        "fixed_ram_va": hdr.bss_end,
        "input_value_slots": _detect_input_value_slots(
            data, resolved_funcs, resolved_globals
        ),
        "scene_count": _detect_scene_count(data, resolved_funcs),
        "mtrinfo_size_bytes": _detect_mtrinfo_size(data, resolved_funcs),
        "hdlmfd_curr_gps_offset": _detect_gps_offset(data, resolved_funcs),
    }

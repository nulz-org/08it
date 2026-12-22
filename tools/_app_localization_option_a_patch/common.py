"""Constants, wrapping helpers, and word-wrap runtime hazard audit for Option A."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import struct
from typing import Any

from tools.app_localization_bot_contracts import (
    APP_BASE,
    FdlFont,
    dcw_char_px,
    read_u32,
)
from tools.app_mfd_ram_module import CODE_CAVE_SIZE, STAGE0_BLOB_SHA256

ROOT = Path(__file__).resolve().parents[2]
APP_RUNTIME_BASE = APP_BASE
X2J_JP_FONT_VA = 0x080CD024
X2J_PROP_FONT_VA = 0x081E023D
DEFAULT_X2J_APP = Path("work/hdd1-root/X2J/APP/APP.BIN")
DEFAULT_X2E_APP = Path(
    "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/APP/APP0001"
)

SCHEMA_VERSION = 1
MASK32 = 0xFFFFFFFF
DEFAULT_OUT = ROOT / "refs" / "app-localization-option-a-patch-evidence.json"
STAGE0_EVIDENCE_PATH = ROOT / "refs" / "app-mfd-ram-module-evidence.json"

SHIFT_BREAKPOINT_SLOT = 7849

VERIFIED_NULL_INDEX_SLOTS: frozenset[int] = frozenset(
    (
        6091,
        6516,
        11128,
        11133,
        11134,
        11140,
        11141,
        11143,
        11145,
        11146,
        11149,
        11151,
        11156,
        11157,
        11166,
        11834,
        11837,
        11838,
        11839,
        11842,
        11843,
        11845,
        11858,
        11861,
        13304,
        13305,
        13306,
        13307,
        13308,
        13309,
        13310,
        13311,
        13312,
        13313,
        18398,
        18403,
        18419,
        18428,
        18437,
    )
)

EXCLUDED_MISALIGNED_NULL_RANGE = (17241, 18202)

WORD_WRAP_RUNTIME_REGIONS: tuple[tuple[str, int, int], ...] = (
    ("hmi_is_word_wrap_codec", 0x08ADCE70, 24),
    ("hmi_find_word_boundary", 0x08ADCB00, 98),
    ("hmi_find_word_boundary_iso", 0x08ADCBEC, 272),
    ("hmi_find_word_boundary_mb", 0x08ADCD1C, 306),
    ("hmi_word_wrap_char_len", 0x08ADCB74, 114),
    ("hmi_is_break_delim", 0x08ADCA74, 76),
    ("hmi_is_no_break_before", 0x08ADCAC0, 42),
    ("hmi_is_open_paren", 0x08ADCAEA, 22),
)

PRINTF_FMT_RE = re.compile(r"%(?:%|[-+ #0]*\d*(?:\.\d+)?[hlL]?[diuoxXfFeEgGcsp])")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_printf_specifiers(text: str) -> list[str]:
    return [tok for tok in PRINTF_FMT_RE.findall(text) if tok != "%%"]


def line_width_px(
    text: str, font_jp: FdlFont, font_lat: FdlFont, font_w: int = 24
) -> int:
    return sum(
        dcw_char_px(ord(ch), font_jp, font_lat, font_w, proportional=True)
        for ch in text
    )


def wrap_text_word_boundary_cr(
    text: str,
    budget_px: int,
    font_jp: FdlFont,
    font_lat: FdlFont,
    font_w: int = 24,
) -> tuple[str, bool]:
    """Deterministically wrap each CR-delimited paragraph at ASCII spaces so
    lines stay within budget_px wherever a space boundary exists.

    Replaces ASCII space (0x20) with CR (0x0d) and strips redundant trailing
    spaces before a break, so output byte length is <= input byte length.
    """
    if budget_px <= 0:
        return text, False
    out_lines: list[str] = []
    for para in text.split("\r"):
        if (
            line_width_px(para, font_jp, font_lat, font_w) <= budget_px
            or " " not in para
        ):
            out_lines.append(para)
            continue
        words = para.split(" ")
        cur = words[0]
        for word in words[1:]:
            if not word:
                cand = cur + " "
                if line_width_px(cand, font_jp, font_lat, font_w) <= budget_px:
                    cur = cand
                continue
            cand = (cur + " " + word) if not cur.endswith(" ") else (cur + word)
            if line_width_px(cand, font_jp, font_lat, font_w) <= budget_px:
                cur = cand
            else:
                out_lines.append(cur.rstrip(" "))
                cur = word
        out_lines.append(cur.rstrip(" "))
    wrapped = "\r".join(out_lines)
    return wrapped, (wrapped != text)


def load_verified_stage0_blob(evidence_path: Path = STAGE0_EVIDENCE_PATH) -> bytes:
    report = json.loads(evidence_path.read_text(encoding="utf-8"))
    patches = report["candidate_output"]["patches"]
    cave_entry = next(p for p in patches if p["id"] == "stage0_code_cave")
    blob = bytes.fromhex(cave_entry["modified_bytes"])
    if len(blob) != CODE_CAVE_SIZE:
        raise ValueError(
            f"stage0 blob length mismatch: {len(blob)} != {CODE_CAVE_SIZE}"
        )
    digest = sha256_bytes(blob)
    if digest != STAGE0_BLOB_SHA256:
        raise ValueError(
            f"stage0 blob sha256 mismatch: {digest} != {STAGE0_BLOB_SHA256}"
        )
    return blob


def audit_word_wrap_runtime_hazard(x2j: bytes) -> dict[str, Any]:
    """Prove from exact X2J92044 bytes why patching 0x08adce70 alone to accept
    EUC-JP (0x80ff0002) is unsafe for kept-Japanese strings."""
    regions = []
    for name, va, size in WORD_WRAP_RUNTIME_REGIONS:
        off = va - APP_BASE
        chunk = x2j[off : off + size]
        regions.append(
            {
                "id": name,
                "va": f"0x{va:08x}",
                "file_offset": f"0x{off:08x}",
                "size_bytes": size,
                "sha256": sha256_bytes(chunk),
            }
        )

    pred_literal = read_u32(x2j, 0x08ADCE84)
    if pred_literal != 0x80FF0003:
        raise ValueError(f"Unexpected 0x08adce84 codec literal: 0x{pred_literal:08x}")
    char_len_latin1_literal = read_u32(x2j, 0x08ADCBE8)
    char_len_error_i16 = struct.unpack_from("<h", x2j, 0x08ADCBE6 - APP_BASE)[0]
    if char_len_latin1_literal != 0x80FF0003 or char_len_error_i16 != 255:
        raise ValueError(
            f"Unexpected 0x08adcb74 literals: codec=0x{char_len_latin1_literal:08x}, err={char_len_error_i16}"
        )
    if read_u32(x2j, 0x08ADCB64) != 0x08ADCBEC:
        raise ValueError("0x08adcb64 does not target 0x08adcbec")
    if read_u32(x2j, 0x08ADCB68) != 0x08ADCD1C:
        raise ValueError("0x08adcb68 does not target 0x08adcd1c")
    if read_u32(x2j, 0x08ADCE60) != 0x08ADCB74:
        raise ValueError("0x08adce60 does not target 0x08adcb74")

    pred_orig_hex = x2j[0x08ADCE70 - APP_BASE : 0x08ADCE84 - APP_BASE].hex()
    return {
        "verified_regions": regions,
        "predicate_va": "0x08adce70",
        "predicate_original_20b_hex": pred_orig_hex,
        "predicate_accepted_codec": f"0x{pred_literal:08x}",
        "char_len_helper_va": "0x08adcb74",
        "char_len_latin1_literal": f"0x{char_len_latin1_literal:08x}",
        "char_len_invalid_utf8_return": char_len_error_i16,
        "standalone_predicate_patch_safe_for_euc_jp": False,
        "hazard_summary": (
            "0x08adcb74 treats any codec != 0x80ff0003 (Latin-1) as UTF-8: for "
            "kept-Japanese EUC-JP strings (0x80ff0002), lead bytes 0x8e..0xc1 "
            "return error length 255 (aborting the line scan) and lead bytes "
            "0xe0..0xef return length 3 instead of 2 (desynchronizing 0x08adcd1c "
            "onto a trail byte and risking mid-character splits). Pre-wrapping "
            "multi-line English strings with CR (0x0d) at ASCII spaces avoids "
            "modifying executable code and is 100% safe for both English and "
            "kept-Japanese strings."
        ),
        "selected_mitigation": "pure_data_word_boundary_cr_prewrap",
    }

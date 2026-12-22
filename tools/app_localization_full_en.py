"""Full English Option A localization overlay for owned X2J92044 APP.BIN.

Extends the verified Option A Compact baseline (X2ED2001-aligned slots + native
ASCII width protection) with the tracked JDM-only and VR NULL-index dictionary
in ``defs/option-a-jdm-en-translations.csv`` so that every active Japanese
kana/kanji slot in ``X2J_JP_TABLE_VA`` (8,815 active slots) is translated to
pure printable ASCII English while preserving:

1. All 11 regional metric unit slots (``REGIONAL_UNIT_PRESERVE_SLOTS``).
2. Exact ``printf`` format-specifier sequences and ``*`` placeholder counts.
3. Single-line discipline (no ``\\r`` inserted into single-line JP slots) and
   deterministic word-boundary ``\\r`` pre-wrapping for multi-line JP slots.
4. Zero missing glyphs in the embedded DynaComware ``FDL Font`` tables
   (``0x080cd024`` and ``0x081e023d``).
5. Strict byte-packed pool fit inside ``[0x098AD1C8, 0x098D4700)``, leaving the
   persistent bundle autoload/MFD1/MFDM region ``[0x098D4700, 0x098D922E)``
   completely untouched with ~15 KiB of additional headroom.

No source image is modified.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
import statistics
import sys
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.app_localization_bot_contracts import (  # noqa: E402
    OWNED_APP_ID,
    REGIONAL_UNIT_PRESERVE_SLOTS,
    X2ED_APP_ID,
    FdlFont,
    load_registered_image,
    measure_text_px,
    read_cstr_bytes,
    read_u32,
)
from tools.app_localization_compare import (  # noqa: E402
    STRING_TABLE_SLOTS,
    X2J_JP_TABLE_VA,
    aligned4,
)
from tools.app_localization_option_a_patch import (  # noqa: E402
    apply_option_a_patch,
    extract_printf_specifiers,
    plan_option_a_slots,
    wrap_text_word_boundary_cr,
)

APP_RUNTIME_BASE = 0x08002000
X2J_JP_FONT_VA = 0x080CD024
X2J_PROP_FONT_VA = 0x081E023D

SCHEMA_VERSION = 1
DEFAULT_CSV_PATH = ROOT / "defs" / "option-a-jdm-en-translations.csv"
DEFAULT_COMPACT_CSV_PATH = ROOT / "defs" / "option-a-x2ed-compact-slots.csv"
DEFAULT_OUTPUT_PATH = ROOT / "refs" / "app-localization-full-en-evidence.json"
CSV_FIELDS = ["jp_euc_jp_hex", "first_slot_hex", "jp_text_escaped", "en_text_escaped"]
COMPACT_CSV_FIELDS = ["slot_hex", "jp_sha256_16", "en_text_escaped"]
PERSISTENT_EMBEDDED_CODE_VA = 0x098D4700

# Live bench UI-verified slot overrides fixing text overflow, truncation, Japanese
# postposition overlaps, and inverted semantics observed on 08IT hardware.
UI_LAYOUT_SLOT_OVERRIDES: dict[int, bytes] = {
    # Startup driving warning banners (fit inside OEM dialog box without overflow):
    0x0005: b"Don't drink and drive.",
    0x0007: b"Do not operate while driving.\rAlways obey traffic regulations.",
    0x1EC9: b"Restrict menus while driving?",
    0x3D20: b"Obey actual traffic regulations.",
    # Settings -> Display Adjustment: JDM '画面消し' turns display OFF when lamp is ON!
    0x01E5: b"Display Off",
    # Settings -> Volume and Beeps: 'Phone Incoming Vol.' touched the [-] button border.
    0x025D: b"Incoming Vol.",
    # On-screen keyboard (Rename Page & general input): 'Lowercase'/'Delete' overflowed keys.
    0x2CC0: b"abc",
    0x2CC1: b"ABC",
    0x36B0: b"Del",
    # Destination menu: Japanese right-hand postposition suffixes ('へ帰る'/'から'/'ほか')
    # collided with English left-hand tile labels ('HomeReturn', 'AddreFrom', 'POI CategoMore').
    0x3592: b" ",
    0x35BE: b" ",
    0x35C0: b" ",
    # Route menu: 'Route Calculation Criteria' truncated to 'Route Calculati...'.
    0x3AC3: b"Route Options",
    0x3B35: b"Route Options",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def contains_japanese_script(text: str) -> bool:
    """Return True if text contains any Hiragana, Katakana, Kanji, or halfwidth Kana."""
    return any(
        ("\u3040" <= ch <= "\u30ff")
        or ("\u4e00" <= ch <= "\u9fff")
        or ("\uff66" <= ch <= "\uff9f")
        for ch in text
    )


def escape_csv_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\r", "\\r")


def unescape_csv_text(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "r":
                out.append("\r")
                i += 2
                continue
            if nxt == "\\":
                out.append("\\")
                i += 2
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def load_jdm_en_translations(
    csv_path: Path = DEFAULT_CSV_PATH,
) -> dict[bytes, dict[str, Any]]:
    """Load and validate the canonical JDM/VR Japanese -> English CSV dictionary."""
    entries: dict[bytes, dict[str, Any]] = {}
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != CSV_FIELDS:
            raise ValueError(
                f"{csv_path}: header {reader.fieldnames}; expected {CSV_FIELDS}"
            )
        for row_num, row in enumerate(reader, start=2):
            raw_hex = row["jp_euc_jp_hex"]
            try:
                raw_jp = bytes.fromhex(raw_hex)
            except ValueError as exc:
                raise ValueError(
                    f"{csv_path}:{row_num}: invalid hex {raw_hex!r}"
                ) from exc
            if raw_jp in entries:
                raise ValueError(
                    f"{csv_path}:{row_num}: duplicate jp_euc_jp_hex {raw_hex}"
                )
            jp_text = unescape_csv_text(row["jp_text_escaped"])
            en_text = unescape_csv_text(row["en_text_escaped"])
            decoded_jp = raw_jp.decode("euc_jp", errors="strict")
            if decoded_jp != jp_text:
                raise ValueError(
                    f"{csv_path}:{row_num}: jp_text_escaped mismatch with raw EUC-JP bytes"
                )
            if not en_text.strip():
                raise ValueError(f"{csv_path}:{row_num}: empty English translation")
            for ch in en_text:
                cp = ord(ch)
                if cp != 0x0D and not (0x20 <= cp <= 0x7E):
                    raise ValueError(
                        f"{csv_path}:{row_num}: disallowed character U+{cp:04X} in {en_text!r}"
                    )
            entries[raw_jp] = {
                "raw_hex": raw_hex,
                "first_slot_hex": row["first_slot_hex"],
                "jp_text": jp_text,
                "en_text": en_text,
                "en_bytes": en_text.encode("ascii"),
            }
    if not entries:
        raise ValueError(f"{csv_path}: dictionary is empty")
    return entries


def load_compact_option_a_slot_table(
    csv_path: Path = DEFAULT_COMPACT_CSV_PATH,
) -> dict[int, tuple[str, bytes]]:
    """Load the self-contained Option A Compact slot table (no X2ED2001 required)."""
    entries: dict[int, tuple[str, bytes]] = {}
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames != COMPACT_CSV_FIELDS:
            raise ValueError(
                f"{csv_path}: header {reader.fieldnames}; expected {COMPACT_CSV_FIELDS}"
            )
        for row_num, row in enumerate(reader, start=2):
            slot = int(row["slot_hex"], 16)
            if slot in entries:
                raise ValueError(f"{csv_path}:{row_num}: duplicate slot 0x{slot:04x}")
            if slot in REGIONAL_UNIT_PRESERVE_SLOTS:
                raise ValueError(
                    f"{csv_path}:{row_num}: forbidden override on regional slot 0x{slot:04x}"
                )
            jp_h16 = row["jp_sha256_16"].strip().lower()
            if len(jp_h16) != 16:
                raise ValueError(
                    f"{csv_path}:{row_num}: invalid jp_sha256_16 {jp_h16!r}"
                )
            en_text = unescape_csv_text(row["en_text_escaped"])
            for ch in en_text:
                cp = ord(ch)
                if cp != 0x0D and not (0x20 <= cp <= 0x7E):
                    raise ValueError(
                        f"{csv_path}:{row_num}: disallowed U+{cp:04X} in {en_text!r}"
                    )
            entries[slot] = (jp_h16, en_text.encode("ascii"))
    if not entries:
        raise ValueError(f"{csv_path}: compact slot table is empty")
    return entries


def _load_compact_payloads_from_csv(
    x2j: bytes, compact_csv_path: Path
) -> dict[int, bytes]:
    overrides = load_compact_option_a_slot_table(compact_csv_path)
    compact: dict[int, bytes] = {}
    matched = 0
    for slot in range(STRING_TABLE_SLOTS):
        ptr = read_u32(x2j, X2J_JP_TABLE_VA + slot * 4)
        if ptr == 0:
            continue
        jp_bytes = read_cstr_bytes(x2j, ptr)
        if slot in overrides:
            exp_h16, en_bytes = overrides[slot]
            got_h16 = hashlib.sha256(jp_bytes).hexdigest()[:16]
            if got_h16 != exp_h16:
                raise ValueError(
                    f"Compact slot 0x{slot:04x} JP hash mismatch: "
                    f"{got_h16} != {exp_h16} (wrong source APP.BIN?)"
                )
            compact[slot] = en_bytes
            matched += 1
        else:
            compact[slot] = jp_bytes
    if matched != len(overrides):
        raise ValueError(
            f"Matched {matched}/{len(overrides)} compact slots in source APP.BIN"
        )
    return compact


def build_compact_option_a_slot_payloads(
    x2j: bytes,
    x2e: bytes | None = None,
    *,
    compact_csv_path: Path = DEFAULT_COMPACT_CSV_PATH,
) -> dict[int, bytes]:
    """Build Option A Compact slot payloads from self-contained CSV or live X2ED2001."""
    if x2e is None:
        return _load_compact_payloads_from_csv(x2j, compact_csv_path)

    font_jp = FdlFont(x2j, X2J_JP_FONT_VA)
    font_lat = FdlFont(x2j, X2J_PROP_FONT_VA)
    base_plan = plan_option_a_slots(x2j, x2e, font_jp, font_lat)
    raw_slots: dict[int, bytes] = {
        int(k): bytes(v) for k, v in base_plan["slot_payloads"].items()
    }
    compact: dict[int, bytes] = dict(raw_slots)
    for slot, en_bytes in sorted(raw_slots.items()):
        ptr = read_u32(x2j, X2J_JP_TABLE_VA + slot * 4)
        if ptr == 0:
            continue
        jp_bytes = read_cstr_bytes(x2j, ptr)
        if jp_bytes == en_bytes:
            continue
        jp_text = jp_bytes.decode("euc_jp", errors="replace")
        en_text = en_bytes.decode("euc_jp", errors="replace")
        _, jp_px, _ = measure_text_px(jp_text, font_jp, font_lat, 24)
        _, en_px, _ = measure_text_px(en_text, font_jp, font_lat, 24)
        if jp_px == 0:
            continue
        ratio = en_px / jp_px
        if all(0x20 <= b <= 0x7E or b == 0x0D for b in jp_bytes) and ratio > 1.5:
            compact[slot] = jp_bytes
    return compact


def _translate_overlay_entry(
    slot: int,
    entry: dict[str, Any],
    font_jp: FdlFont,
    font_lat: FdlFont,
) -> tuple[bytes, bool, int, int]:
    jp_text = str(entry["jp_text"])
    en_text = str(entry["en_text"])
    if extract_printf_specifiers(jp_text) != extract_printf_specifiers(en_text):
        raise ValueError(
            f"printf specifier mismatch at slot 0x{slot:04x}: "
            f"{extract_printf_specifiers(jp_text)} != {extract_printf_specifiers(en_text)}"
        )
    if jp_text.count("*") != en_text.count("*"):
        raise ValueError(
            f"wildcard '*' count mismatch at slot 0x{slot:04x}: {jp_text!r} -> {en_text!r}"
        )

    jl, jmax, _ = measure_text_px(jp_text, font_jp, font_lat, 24, proportional=True)
    if jl == 1 and "\r" in en_text:
        raise ValueError(
            f"Single-line JP slot 0x{slot:04x} has CR in translation: {en_text!r}"
        )

    en_final = en_text
    was_prewrapped = False
    if jl >= 2:
        _, emax, _ = measure_text_px(en_final, font_jp, font_lat, 24, proportional=True)
        if emax > jmax and " " in en_final:
            wrapped, changed = wrap_text_word_boundary_cr(
                en_final, jmax, font_jp, font_lat, 24
            )
            if changed:
                en_final = wrapped
                was_prewrapped = True

    for ch in en_final:
        cp = ord(ch)
        if (
            cp != 0x0D
            and font_lat.glyph_adv(cp) is None
            and font_jp.glyph_adv(cp) is None
        ):
            raise ValueError(f"Missing FDL Font glyph U+{cp:04X} at slot 0x{slot:04x}")

    _, emax_final, _ = measure_text_px(
        en_final, font_jp, font_lat, 24, proportional=True
    )
    return en_final.encode("ascii"), was_prewrapped, jmax, emax_final


def _apply_ui_layout_overrides(
    x2j: bytes,
    full_payloads: dict[int, bytes],
    font_jp: FdlFont,
    font_lat: FdlFont,
) -> None:
    for slot, override_bytes in sorted(UI_LAYOUT_SLOT_OVERRIDES.items()):
        if slot in REGIONAL_UNIT_PRESERVE_SLOTS:
            raise ValueError(
                f"UI override forbidden on regional unit slot 0x{slot:04x}"
            )
        if slot not in full_payloads:
            raise ValueError(f"UI override references inactive slot 0x{slot:04x}")
        override_text = override_bytes.decode("ascii")
        orig_ptr = read_u32(x2j, X2J_JP_TABLE_VA + slot * 4)
        orig_jp_text = read_cstr_bytes(x2j, orig_ptr).decode("euc_jp", errors="strict")
        if extract_printf_specifiers(orig_jp_text) != extract_printf_specifiers(
            override_text
        ):
            raise ValueError(f"UI override printf mismatch at slot 0x{slot:04x}")
        if orig_jp_text.count("*") != override_text.count("*"):
            raise ValueError(f"UI override wildcard mismatch at slot 0x{slot:04x}")
        for ch in override_text:
            cp = ord(ch)
            if cp == 0x0D:
                continue
            if not (0x20 <= cp <= 0x7E):
                raise ValueError(
                    f"UI override disallowed U+{cp:04X} at slot 0x{slot:04x}"
                )
            if font_lat.glyph_adv(cp) is None and font_jp.glyph_adv(cp) is None:
                raise ValueError(
                    f"UI override missing FDL glyph U+{cp:04X} at slot 0x{slot:04x}"
                )
        full_payloads[slot] = override_bytes


def _verify_no_remaining_japanese(full_payloads: dict[int, bytes]) -> None:
    remaining_jp_slots = [
        slot
        for slot, raw in full_payloads.items()
        if slot not in REGIONAL_UNIT_PRESERVE_SLOTS
        and contains_japanese_script(raw.decode("euc_jp", errors="replace"))
    ]
    if remaining_jp_slots:
        sample = [f"0x{s:04x}" for s in remaining_jp_slots[:10]]
        raise ValueError(
            f"{len(remaining_jp_slots)} Japanese kana/kanji slots remain untranslated: {sample}"
        )


def _compute_pool_budget(x2j: bytes, full_payloads: dict[int, bytes]) -> dict[str, Any]:
    j_ptrs = sorted(
        {
            read_u32(x2j, X2J_JP_TABLE_VA + i * 4)
            for i in range(STRING_TABLE_SLOTS)
            if read_u32(x2j, X2J_JP_TABLE_VA + i * 4) != 0
        }
    )
    pool_start_va = j_ptrs[0]
    pool_end_va = (
        x2j.find(b"\x00", j_ptrs[-1] - APP_RUNTIME_BASE) + 1 + APP_RUNTIME_BASE
    )
    pool_capacity = pool_end_va - pool_start_va

    unique_strings = set(full_payloads.values())
    bp_used = sum(len(b) + 1 for b in unique_strings)
    a4_used = sum(aligned4(len(b) + 1) for b in unique_strings)
    bp_end_va = pool_start_va + bp_used
    slack_before_embedded = PERSISTENT_EMBEDDED_CODE_VA - bp_end_va
    if slack_before_embedded < 0:
        raise ValueError(
            f"Full EN byte-packed pool overflows EMBEDDED_CODE_VA 0x{PERSISTENT_EMBEDDED_CODE_VA:08x} "
            f"by {-slack_before_embedded} bytes"
        )
    return {
        "pool_start_va": f"0x{pool_start_va:08x}",
        "pool_end_va": f"0x{pool_end_va:08x}",
        "pool_capacity_bytes": pool_capacity,
        "unique_strings_total": len(unique_strings),
        "byte_packed_used_bytes": bp_used,
        "byte_packed_end_va": f"0x{bp_end_va:08x}",
        "byte_packed_headroom_bytes": pool_capacity - bp_used,
        "persistent_embedded_code_va": f"0x{PERSISTENT_EMBEDDED_CODE_VA:08x}",
        "slack_before_embedded_code_bytes": slack_before_embedded,
        "aligned4_used_bytes": a4_used,
        "aligned4_headroom_bytes": pool_capacity - a4_used,
    }


def build_full_en_option_a_slot_payloads(
    x2j: bytes,
    x2e: bytes | None = None,
    *,
    csv_path: Path = DEFAULT_CSV_PATH,
    compact_csv_path: Path = DEFAULT_COMPACT_CSV_PATH,
) -> tuple[dict[int, bytes], dict[str, Any]]:
    """Build complete English Option A Compact + JDM/VR slot payloads and audit stats."""
    font_jp = FdlFont(x2j, X2J_JP_FONT_VA)
    font_lat = FdlFont(x2j, X2J_PROP_FONT_VA)

    compact_payloads = build_compact_option_a_slot_payloads(
        x2j, x2e, compact_csv_path=compact_csv_path
    )
    dictionary = load_jdm_en_translations(csv_path)

    full_payloads: dict[int, bytes] = {}
    used_keys: set[bytes] = set()
    overlay_slots = 0
    preserved_regional_count = 0
    prewrapped_overlay_count = 0
    overlay_jp_raw_bytes = 0
    overlay_en_raw_bytes = 0
    overlay_ratios: list[float] = []
    seen_unique_overlay: set[bytes] = set()

    for slot, raw in sorted(compact_payloads.items()):
        if slot in REGIONAL_UNIT_PRESERVE_SLOTS:
            orig_ptr = read_u32(x2j, X2J_JP_TABLE_VA + slot * 4)
            if raw != read_cstr_bytes(x2j, orig_ptr):
                raise ValueError(
                    f"Protected regional unit slot 0x{slot:04x} was mutated"
                )
            full_payloads[slot] = raw
            preserved_regional_count += 1
            continue

        if raw not in dictionary:
            full_payloads[slot] = raw
            continue

        en_bytes, was_prewrapped, jmax, emax_final = _translate_overlay_entry(
            slot, dictionary[raw], font_jp, font_lat
        )
        full_payloads[slot] = en_bytes
        used_keys.add(raw)
        overlay_slots += 1
        if raw not in seen_unique_overlay:
            seen_unique_overlay.add(raw)
            if was_prewrapped:
                prewrapped_overlay_count += 1
            overlay_jp_raw_bytes += len(raw)
            overlay_en_raw_bytes += len(en_bytes)
            if jmax > 0:
                overlay_ratios.append(emax_final / jmax)

    unused_keys = set(dictionary.keys()) - used_keys
    if unused_keys:
        sample = sorted(k.hex() for k in unused_keys)[:5]
        raise ValueError(
            f"{len(unused_keys)} unused rows in {csv_path}; sample: {sample}"
        )

    _apply_ui_layout_overrides(x2j, full_payloads, font_jp, font_lat)
    _verify_no_remaining_japanese(full_payloads)
    pool_budget = _compute_pool_budget(x2j, full_payloads)

    overlay_ratios.sort()
    n_rat = len(overlay_ratios)
    stats = {
        "dictionary_path": str(csv_path.relative_to(ROOT))
        if csv_path.is_relative_to(ROOT)
        else str(csv_path),
        "dictionary_sha256": sha256_bytes(csv_path.read_bytes()),
        "total_active_slots": len(full_payloads),
        "overlay_unique_strings": len(seen_unique_overlay),
        "overlay_translated_slots": overlay_slots,
        "preserved_regional_unit_slots": preserved_regional_count,
        "remaining_japanese_script_slots": 0,
        "overlay_prewrapped_multiline_strings": prewrapped_overlay_count,
        "overlay_jp_raw_bytes": overlay_jp_raw_bytes,
        "overlay_en_raw_bytes": overlay_en_raw_bytes,
        "overlay_raw_byte_delta": overlay_en_raw_bytes - overlay_jp_raw_bytes,
        "overlay_width_audit_at_24px": {
            "count": n_rat,
            "le_1_00x": sum(1 for r in overlay_ratios if r <= 1.0),
            "le_1_25x": sum(1 for r in overlay_ratios if r <= 1.25),
            "le_1_50x": sum(1 for r in overlay_ratios if r <= 1.5),
            "gt_1_50x": sum(1 for r in overlay_ratios if r > 1.5),
            "gt_2_00x": sum(1 for r in overlay_ratios if r > 2.0),
            "median_ratio": round(statistics.median(overlay_ratios), 3),
            "p90_ratio": round(overlay_ratios[int(0.90 * (n_rat - 1))], 3),
            "p95_ratio": round(overlay_ratios[int(0.95 * (n_rat - 1))], 3),
            "max_ratio": round(overlay_ratios[-1], 3),
        },
        "pool_budget": pool_budget,
    }
    return full_payloads, stats


def build_full_en_report(
    *, csv_path: Path = DEFAULT_CSV_PATH
) -> tuple[dict[str, Any], bytes]:
    x2j_meta, x2j = load_registered_image(OWNED_APP_ID)
    x2e_meta, x2e = load_registered_image(X2ED_APP_ID)

    full_payloads, stats = build_full_en_option_a_slot_payloads(
        x2j, x2e, csv_path=csv_path
    )
    bp_blob, bp_meta = apply_option_a_patch(
        x2j, full_payloads, original_x2j_blob=x2j, byte_packed=True
    )
    _a4_blob, a4_meta = apply_option_a_patch(
        x2j, full_payloads, original_x2j_blob=x2j, byte_packed=False
    )

    report = {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "verified full English Option A Compact + JDM/VR localization on "
            "owned X2J92044 APP.BIN (zero remaining Japanese kana/kanji slots "
            "in X2J_JP_TABLE_VA); offline static verification"
        ),
        "inputs": {
            "x2j_app_id": OWNED_APP_ID,
            "x2j_app_sha256": x2j_meta["sha256"],
            "x2ed_app_id": X2ED_APP_ID,
            "x2ed_app_sha256": x2e_meta["sha256"],
        },
        "full_en_overlay": stats,
        "standalone_byte_packed_patch": {
            "output_sha256": bp_meta["output_sha256"],
            "changed_byte_count": bp_meta["changed_byte_count"],
            "pool_used_bytes": bp_meta["pool_used_bytes"],
            "pool_headroom_bytes": bp_meta["pool_headroom_bytes"],
            "trailing_checksum": bp_meta["trailing_checksum"],
            "zero_code_bytes_modified": bp_meta["zero_code_bytes_modified"],
        },
        "standalone_aligned4_patch": {
            "output_sha256": a4_meta["output_sha256"],
            "changed_byte_count": a4_meta["changed_byte_count"],
            "pool_used_bytes": a4_meta["pool_used_bytes"],
            "pool_headroom_bytes": a4_meta["pool_headroom_bytes"],
            "trailing_checksum": a4_meta["trailing_checksum"],
            "zero_code_bytes_modified": a4_meta["zero_code_bytes_modified"],
        },
    }
    return report, bp_blob


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify full English Option A + JDM/VR localization on X2J92044 APP.BIN."
    )
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV_PATH)
    parser.add_argument("--output", type=Path, help="Write JSON evidence here")
    parser.add_argument(
        "--check", type=Path, help="Compare generated JSON against existing file"
    )
    args = parser.parse_args(argv)

    report, _ = build_full_en_report(csv_path=args.csv)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    if args.check is not None:
        expected = args.check.read_text(encoding="utf-8")
        if rendered != expected:
            print(f"ERROR: evidence differs from {args.check}", file=sys.stderr)
            return 1
        print(f"OK: evidence matches {args.check}")
        return 0
    if args.output is None:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

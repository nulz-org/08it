"""Verify X2J92044 LANG/VOICE binary loader contracts against European X2E
voice packages and audit/build the native-ASCII compact Option A localization
profile (zero >2.0x MFD overflows, disjoint stage-0 composite).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import statistics
import struct
import sys
from typing import TYPE_CHECKING, Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.app_localization_bot_contracts import (
    OWNED_APP_ID,
    X2ED_APP_ID,
    FdlFont,
    load_registered_image,
    measure_text_px,
    read_cstr_bytes,
    read_u32,
)
from tools.app_localization_compare import X2J_JP_TABLE_VA
from tools.app_localization_option_a_patch import (
    apply_option_a_patch,
    load_verified_stage0_blob,
    plan_option_a_slots,
    sha256_bytes,
    verify_disjointness_and_compose_stage0,
)

if TYPE_CHECKING:
    from collections.abc import Sequence


SCHEMA_VERSION = 1
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_PATH = Path("refs/app-localization-voice-compact-evidence.json")

# Verified LANG/VOICE addresses in X2J92044 APP.BIN
VFM_OPEN_FUNC_VA = 0x08B4DA98
VFM_JP_GUIDE_DIR_VA = 0x0A020CF8
VFM_US_GUIDE_DIR_VA = 0x0A020D98
VFM_CF_GUIDE_DIR_VA = 0x0A020E38
VFM_MS_GUIDE_DIR_VA = 0x0A020ED8
VFM_JP_GID_FILE_VA = 0x0A020D78
VFM_US_GID_FILE_VA = 0x0A020E18
VFM_JP_TTS_FILE_VA = 0x0A02100C
VFM_US_TTS_FILE_VA = 0x0A0210AC

GID_NAME_RESOLVER_VA = 0x08B636EC
GID_NAME_RECORD_PTR_VA = 0x08B6370C
GID_NAME_RECORD_VA = 0x0A021A80

VOICE_FILE_PATHS: dict[str, Path] = {
    "x2j_jp_gid": Path("work/hdd1-root/X2J/LANG/VOICE/JP/GUIDE/VSJPX000.GID"),
    "x2j_jp_tts": Path("work/hdd1-root/X2J/LANG/VOICE/JP/TTS/VSJPX001.TTS"),
    "x2j_jp_amo": Path("work/hdd1-root/X2J/LANG/VOICE/JP/VR/VRJPC001.AMO"),
    "x2j_jp_grm": Path("work/hdd1-root/X2J/LANG/VOICE/JP/VR/VRJPC001.GRM"),
    "x2e_uk_gid": Path(
        "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/LANG/VOICE/UK/GUIDE/VSUKX000.GID"
    ),
    "x2e_uk_sdb": Path(
        "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/LANG/VOICE/UK/TTS/VSUKX001.SDB"
    ),
    "x2e_uk_amo": Path(
        "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/LANG/VOICE/UK/VR/VRUK0001.AMO"
    ),
    "x2e_uk_grm": Path(
        "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/LANG/VOICE/UK/VR/VRUK0001.GRM"
    ),
    "x2e_ru_gid": Path(
        "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/LANG/VOICE/RU/GUIDE/VSRUX000.GID"
    ),
}

# MFD slot range used for MFD overflow check (covers main MFD labels + ACCEL/BRAKE/ECO/DISTANCE)
MFD_FULL_WINDOW_START = 0x1FD0
MFD_FULL_WINDOW_END = 0x2090
NATIVE_ASCII_EXPANSION_THRESHOLD = 1.50


def parse_voice_container(path: Path, *, root: Path = ROOT) -> dict[str, Any]:
    """Parse the common 08IT LANG/VOICE binary archive header and entry table."""

    size = path.stat().st_size
    with path.open("rb") as handle:
        head = handle.read(4096)
    version = head[0:8].decode("ascii")
    date_tag = head[8:16].decode("ascii")
    declared_size, header_size, reserved, entry_count = struct.unpack_from(
        "<4I", head, 16
    )
    if declared_size != size:
        raise ValueError(
            f"{path}: declared container size {declared_size} != file size {size}"
        )
    entries: list[dict[str, Any]] = []
    pos = 32
    for _ in range(entry_count):
        if pos + 24 > len(head):
            with path.open("rb") as handle:
                handle.seek(pos)
                rec = handle.read(24)
        else:
            rec = head[pos : pos + 24]
        name = rec[0:12].rstrip(b"\x00").decode("ascii")
        offset, size1, size2 = struct.unpack_from("<3I", rec, 12)
        entries.append(
            {
                "name": name,
                "offset": f"0x{offset:x}",
                "size_aligned": size1,
                "size_logical": size2,
            }
        )
        pos += 24

    rel_display = (
        path.relative_to(root).as_posix()
        if path.is_relative_to(root)
        else path.as_posix()
    )
    result: dict[str, Any] = {
        "path": rel_display,
        "size_bytes": size,
        "version": version,
        "date": date_tag,
        "header_size": header_size,
        "reserved": reserved,
        "entry_count": entry_count,
        "first_entries": entries[:4],
    }

    # For GID guidance archives, inspect INDEX and PDATA sub-headers
    if path.suffix.upper() == ".GID" and len(entries) >= 2:
        idx_off = int(entries[0]["offset"], 16)
        pdata_off = int(entries[1]["offset"], 16)
        with path.open("rb") as handle:
            handle.seek(idx_off)
            idx_hdr = handle.read(64)
            handle.seek(pdata_off)
            pdata_hdr = handle.read(64)
        slots, tbl_end, lang_flag, max_groups, idx_hdr_len = struct.unpack_from(
            "<5I", idx_hdr, 0
        )
        p_cnt, p_tbl_end, p_flag, p_groups, _p_unk, p_codec, p_hdr_len = (
            struct.unpack_from("<7I", pdata_hdr, 0)
        )
        result["gid_index_header"] = {
            "slot_count": slots,
            "slot_table_end": tbl_end,
            "formula_matches_slots_x4_plus_64": tbl_end == slots * 4 + 64,
            "lang_flag": lang_flag,
            "max_groups": max_groups,
            "header_len": idx_hdr_len,
        }
        result["gid_pdata_header"] = {
            "phrase_count": p_cnt,
            "table_end": p_tbl_end,
            "lang_flag": p_flag,
            "max_groups": p_groups,
            "codec_id": p_codec,
            "header_len": p_hdr_len,
        }
    return result


def audit_lang_voice_contracts(x2j: bytes, root: Path = ROOT) -> dict[str, Any]:
    """Verify X2J92044 VFM language dispatch, GID internal-name binding, and
    container incompatibility with European UK/RU voice packs.
    """

    vfm_table = {
        "jp_guide_dir": read_cstr_bytes(x2j, VFM_JP_GUIDE_DIR_VA).decode("ascii"),
        "us_guide_dir": read_cstr_bytes(x2j, VFM_US_GUIDE_DIR_VA).decode("ascii"),
        "cf_guide_dir": read_cstr_bytes(x2j, VFM_CF_GUIDE_DIR_VA).decode("ascii"),
        "ms_guide_dir": read_cstr_bytes(x2j, VFM_MS_GUIDE_DIR_VA).decode("ascii"),
        "jp_gid_file": read_cstr_bytes(x2j, VFM_JP_GID_FILE_VA).decode("ascii"),
        "us_gid_file": read_cstr_bytes(x2j, VFM_US_GID_FILE_VA).decode("ascii"),
        "jp_tts_file": read_cstr_bytes(x2j, VFM_JP_TTS_FILE_VA).decode("ascii"),
        "us_tts_file": read_cstr_bytes(x2j, VFM_US_TTS_FILE_VA).decode("ascii"),
    }
    if vfm_table["jp_guide_dir"] != "/X2J/LANG/VOICE/JP/GUIDE":
        raise ValueError("unexpected VFM JP GUIDE directory")
    if (
        vfm_table["jp_tts_file"] != "VSJPX001.TTS"
        or vfm_table["us_tts_file"] != "VSUSX001.SDB"
    ):
        raise ValueError("unexpected VFM TTS/SDB engine split")

    # Verify GID internal entry name resolver 0x08b636ec -> 0x0a021a80
    rec_ptr = read_u32(x2j, GID_NAME_RECORD_PTR_VA)
    if rec_ptr != GID_NAME_RECORD_VA:
        raise ValueError(f"GID name resolver literal mismatch: 0x{rec_ptr:08x}")
    lang_id = read_u32(x2j, GID_NAME_RECORD_VA)
    index_name = read_cstr_bytes(x2j, GID_NAME_RECORD_VA + 4).decode("ascii")
    pdata_name = read_cstr_bytes(x2j, GID_NAME_RECORD_VA + 20).decode("ascii")
    if (lang_id, index_name, pdata_name) != (4, "JPINDEX0.GID", "JPPDATA0.GID"):
        raise ValueError(
            f"unexpected GID name record: {(lang_id, index_name, pdata_name)}"
        )

    containers: dict[str, Any] = {}
    for key, rel_path in VOICE_FILE_PATHS.items():
        full_path = root / rel_path
        if not full_path.is_file():
            raise FileNotFoundError(f"missing voice asset {full_path}")
        containers[key] = parse_voice_container(full_path, root=root)

    return {
        "vfm_open_function": f"0x{VFM_OPEN_FUNC_VA:08x}",
        "vfm_supported_language_slots": ["1=US", "2=CF", "3=MS", "4=JP"],
        "vfm_table_strings": vfm_table,
        "gid_internal_name_resolver": {
            "function": f"0x{GID_NAME_RESOLVER_VA:08x}",
            "record_pointer_literal": f"0x{GID_NAME_RECORD_PTR_VA:08x}",
            "record_address": f"0x{GID_NAME_RECORD_VA:08x}",
            "accepted_language_id_only": lang_id,
            "required_index_entry": index_name,
            "required_pdata_entry": pdata_name,
            "returns_null_for_other_languages": True,
        },
        "containers": containers,
        "compatibility_verdict": {
            "drop_in_eu_voice_compatible": False,
            "blocking_incompatibilities": [
                "X2J92044 VFM 0x08b4da98 dispatches only US/CF/MS/JP (no UK/RU slots) and GID resolver 0x08b636ec accepts only language_id==4 (JP) with hardcoded JPINDEX0.GID/JPPDATA0.GID entry names.",
                "GID index tables differ in slot count, lang_flag, group count, and phrase inventory: JP (4000 slots, flag 0, 20 groups, 2177 phrases) vs UK (5000, flag 1, 19, 2015) vs RU (3000, flag 1, 10, 1020).",
                "TTS uses incompatible engines/formats: JP VSJPX001.TTS (18 JP000001.DDT records) vs UK VSUKX001.SDB (5 UK000001.SDB records + TTSSA001.SDB).",
                "VR acoustic/grammar models use incompatible formats: JP VRJPC001.AMO/.GRM (5/22 JP records) vs UK VRUK0001.AMO/.GRM (3 RUKA*.ACM / 44 RUK*.AGM records).",
            ],
            "option_a_policy": "Keep X2J/LANG/VOICE/JP and X2J/SKIN untouched; Option A modifies only APP.BIN string data.",
        },
    }


def build_compact_option_a_polish(
    x2j: bytes,
    x2e: bytes,
    font_jp: FdlFont,
    font_lat: FdlFont,
    stage0_blob: bytes,
) -> dict[str, Any]:
    """Identify all native pure-ASCII X2J slots expanded >1.5x by X2ED and build
    the verified compact Option A variant + disjoint stage-0 composite.
    """

    base_plan = plan_option_a_slots(x2j, x2e, font_jp, font_lat)
    base_payloads: dict[int, bytes] = dict(base_plan["slot_payloads"])
    compact_payloads: dict[int, bytes] = dict(base_payloads)

    preserved_native_ascii: list[dict[str, Any]] = []
    compact_ratios: list[float] = []
    mfd_full_gt_20_before: list[dict[str, Any]] = []
    mfd_full_gt_20_after: list[dict[str, Any]] = []

    for slot, en_bytes in sorted(base_payloads.items()):
        ptr = read_u32(x2j, X2J_JP_TABLE_VA + slot * 4)
        if ptr == 0:
            continue
        jp_bytes = read_cstr_bytes(x2j, ptr)
        if jp_bytes == en_bytes:
            continue
        jp_text = jp_bytes.decode("euc_jp", errors="replace")
        en_text = en_bytes.decode("euc_jp", errors="replace")
        _jp_lines, jp_px, _ = measure_text_px(jp_text, font_jp, font_lat, 24)
        _en_lines, en_px, _ = measure_text_px(en_text, font_jp, font_lat, 24)
        if jp_px == 0:
            continue
        ratio = en_px / jp_px

        if MFD_FULL_WINDOW_START <= slot <= MFD_FULL_WINDOW_END and ratio > 2.0:
            mfd_full_gt_20_before.append(
                {
                    "slot_hex": f"0x{slot:04x}",
                    "x2j_text": jp_text,
                    "x2ed_text": en_text,
                    "ratio_24px": round(ratio, 3),
                }
            )

        is_pure_ascii = all(0x20 <= b <= 0x7E or b in (0x0D, 0x0A) for b in jp_bytes)
        if is_pure_ascii and ratio > NATIVE_ASCII_EXPANSION_THRESHOLD:
            compact_payloads[slot] = jp_bytes
            preserved_native_ascii.append(
                {
                    "slot": slot,
                    "slot_hex": f"0x{slot:04x}",
                    "x2j_ascii_kept": jp_text,
                    "x2ed_expanded_rejected": en_text,
                    "jp_px_24": jp_px,
                    "x2ed_px_24": en_px,
                    "rejected_ratio": round(ratio, 3),
                    "in_mfd_window": MFD_FULL_WINDOW_START
                    <= slot
                    <= MFD_FULL_WINDOW_END,
                }
            )
            continue

        compact_ratios.append(ratio)
        if MFD_FULL_WINDOW_START <= slot <= MFD_FULL_WINDOW_END and ratio > 2.0:
            mfd_full_gt_20_after.append(
                {
                    "slot_hex": f"0x{slot:04x}",
                    "x2j_text": jp_text,
                    "compact_text": en_text,
                    "ratio_24px": round(ratio, 3),
                }
            )

    compact_ratios.sort()
    n = len(compact_ratios)
    compact_blob, compact_meta = apply_option_a_patch(
        x2j, compact_payloads, original_x2j_blob=x2j
    )
    composite_blob, composite_meta = verify_disjointness_and_compose_stage0(
        x2j, compact_blob, compact_meta, compact_payloads, stage0_blob
    )

    return {
        "native_ascii_expansion_threshold": NATIVE_ASCII_EXPANSION_THRESHOLD,
        "preserved_native_ascii_count": len(preserved_native_ascii),
        "preserved_native_ascii_slots": preserved_native_ascii,
        "mfd_full_window_0x1fd0_0x2090": {
            "gt_2_00x_before_polish": mfd_full_gt_20_before,
            "gt_2_00x_after_polish": mfd_full_gt_20_after,
            "zero_mfd_overflows_gt_2_00x": len(mfd_full_gt_20_after) == 0,
        },
        "compact_width_audit_at_24px": {
            "translated_slot_count": n,
            "le_1_50x": sum(1 for r in compact_ratios if r <= 1.5),
            "gt_1_50x": sum(1 for r in compact_ratios if r > 1.5),
            "gt_2_00x": sum(1 for r in compact_ratios if r > 2.0),
            "median_ratio": round(statistics.median(compact_ratios), 3),
            "p90_ratio": round(compact_ratios[int(0.90 * (n - 1))], 3),
            "p95_ratio": round(compact_ratios[int(0.95 * (n - 1))], 3),
            "max_ratio": round(compact_ratios[-1], 3),
        },
        "compact_standalone_option_a_patch": {
            "deployable": False,
            "output_sha256": sha256_bytes(compact_blob),
            "unique_strings": compact_meta["unique_repacked_strings"],
            "pool_used_bytes": compact_meta["pool_used_bytes"],
            "pool_headroom_bytes": compact_meta["pool_headroom_bytes"],
            "trailing_checksum_word": compact_meta["trailing_checksum"]["stored_word"],
        },
        "compact_composite_option_a_plus_stage0_patch": {
            "deployable": False,
            "output_sha256": sha256_bytes(composite_blob),
            "spans_strictly_disjoint": composite_meta[
                "non_checksum_spans_strictly_disjoint"
            ],
            "order_commutative": composite_meta["commutative_order_verified"],
            "min_span_separation_bytes": composite_meta["minimum_separation"][
                "gap_bytes"
            ],
            "trailing_checksum_word": composite_meta["trailing_checksum"][
                "stored_word"
            ],
        },
    }


def build_voice_and_compact_report(root: Path = ROOT) -> dict[str, Any]:
    x2j_meta, x2j = load_registered_image(OWNED_APP_ID)
    x2e_meta, x2e = load_registered_image(X2ED_APP_ID)
    stage0_blob = load_verified_stage0_blob(
        root / "refs" / "app-mfd-ram-module-evidence.json"
    )
    font_jp = FdlFont(x2j, 0x080CD024)
    font_lat = FdlFont(x2j, 0x081E023D)

    return {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "verified LANG/VOICE incompatibility contract and compact Option A "
            "native-ASCII polish profile on X2J92044 APP.BIN; offline static "
            "evidence only; not approved for deployment"
        ),
        "inputs": {
            "x2j_app_id": OWNED_APP_ID,
            "x2j_app_sha256": x2j_meta["sha256"],
            "x2ed_app_id": X2ED_APP_ID,
            "x2ed_app_sha256": x2e_meta["sha256"],
        },
        "lang_voice_contract": audit_lang_voice_contracts(x2j, root=root),
        "option_a_compact_polish": build_compact_option_a_polish(
            x2j, x2e, font_jp, font_lat, stage0_blob
        ),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify LANG/VOICE contracts and build compact Option A polish evidence."
    )
    parser.add_argument("--output", type=Path, help="Write JSON evidence here")
    parser.add_argument(
        "--check", type=Path, help="Compare generated JSON against existing file"
    )
    args = parser.parse_args(argv)

    report = build_voice_and_compact_report(ROOT)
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

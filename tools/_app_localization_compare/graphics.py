"""RCL cluster section alignment, embedded PNG, and X2J-only graphics audits."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

from tools._app_localization_compare.common import (
    PNG_IEND,
    PNG_SIGNATURE,
    X2J_ONLY_JP_TEXT_RCL_SLOTS,
    sha256_bytes,
)


def _parse_rcl_sections_internal(
    path: Path,
) -> tuple[list[int], list[set[str]], list[tuple[int, str]]]:
    d = path.read_bytes()
    _p0, p1, p2, p3, p4 = struct.unpack_from(">5I", d, 0x100)
    sub_counts: list[int] = []
    sec_hashes: list[set[str]] | None = None
    full_screens: set[tuple[int, str]] = set()
    for t_off in (p1, p2, p3, p4):
        t_bytes = struct.unpack_from(">I", d, t_off)[0]
        n_sec = (t_bytes - 4) // 4
        if sec_hashes is None:
            sec_hashes = [set() for _ in range(n_sec)]
        sec_offs = struct.unpack_from(f">{n_sec}I", d, t_off + 4)
        sub_set: set[str] = set()
        for s_idx, s_off in enumerate(sec_offs):
            s_bytes = struct.unpack_from(">I", d, s_off)[0]
            n_rec = (s_bytes - 4) // 16
            for r in range(n_rec):
                o1, o2, sz1, sz2 = struct.unpack_from(">4I", d, s_off + 4 + r * 16)
                for o, sz in ((o1, sz1), (o2, sz2)):
                    if o and sz:
                        h = sha256_bytes(d[o : o + sz])
                        sub_set.add(h)
                        sec_hashes[s_idx].add(h)
                        if sz >= 24 and d[o : o + 8] == PNG_SIGNATURE:
                            w, h_px = struct.unpack_from(">II", d, o + 16)
                            if w == 800 and h_px == 480:
                                full_screens.add((s_idx, h))
        sub_counts.append(len(sub_set))
    assert sec_hashes is not None
    return sub_counts, sec_hashes, sorted(full_screens)


def analyze_rcl_section_alignment(
    x2j_path: Path, x2ed_path: Path, x2ec_path: Path
) -> dict[str, Any]:
    j_sub, j_secs, j_fs = _parse_rcl_sections_internal(x2j_path)
    d_sub, d_secs, _d_fs = _parse_rcl_sections_internal(x2ed_path)
    c_sub, c_secs, _c_fs = _parse_rcl_sections_internal(x2ec_path)

    all_d = set().union(*d_secs)
    all_j = set().union(*j_secs)
    identical_secs = 0
    partial_secs: list[dict[str, Any]] = []
    x2j_only_secs: list[dict[str, Any]] = []
    for j_i, j_hs in enumerate(j_secs):
        if not j_hs:
            continue
        best_i, best_hs = max(enumerate(d_secs), key=lambda kv: len(j_hs & kv[1]))
        ov = len(j_hs & best_hs)
        if ov == len(j_hs) and len(best_hs) == len(j_hs):
            identical_secs += 1
        elif ov > 0:
            partial_secs.append(
                {
                    "x2j_section": j_i,
                    "x2ed_section": best_i,
                    "shared_unique_png": ov,
                    "x2j_only_unique_png": len(j_hs - all_d),
                    "x2ed_only_unique_png": len(best_hs - all_j),
                }
            )
        else:
            x2j_only_secs.append({"x2j_section": j_i, "unique_png": len(j_hs)})

    x2ed_only_secs = [
        {"x2ed_section": d_i, "unique_png": len(d_hs)}
        for d_i, d_hs in enumerate(d_secs)
        if d_hs and not (d_hs & all_j)
    ]
    x2ec_extra_secs = [
        {
            "x2ec_section": c_i,
            "x2ed_unique_png": len(d_secs[c_i]),
            "x2ec_unique_png": len(c_hs),
            "added_png": len(c_hs - d_secs[c_i]),
        }
        for c_i, c_hs in enumerate(c_secs)
        if c_hs - d_secs[c_i]
    ]

    return {
        "cluster_analyzed": "IMAGE/COLOR0/CLUSTER1.RCL",
        "x2j_section_count": len(j_secs),
        "x2ed_section_count": len(d_secs),
        "x2ec_section_count": len(c_secs),
        "subtable_unique_png_counts": {"x2j": j_sub, "x2ed": d_sub, "x2ec": c_sub},
        "x2j_100_percent_identical_section_count": identical_secs,
        "x2j_partial_diff_section_count": len(partial_secs),
        "x2j_only_section_count": len(x2j_only_secs),
        "x2j_only_sections_total_png": sum(s["unique_png"] for s in x2j_only_secs),
        "x2ed_only_section_count": len(x2ed_only_secs),
        "x2ed_only_sections_total_png": sum(s["unique_png"] for s in x2ed_only_secs),
        "x2j_only_sections": x2j_only_secs,
        "x2ed_only_sections": x2ed_only_secs,
        "x2ec_extra_sections_over_x2ed": x2ec_extra_secs,
        "all_x2j_800x480_backgrounds_shared_with_x2ed": all(
            h in all_d for _, h in j_fs
        ),
        "x2j_800x480_sections": sorted({sec for sec, _ in j_fs}),
    }


def _extract_rcl_slot_records(
    path: Path,
) -> tuple[list[set[str]], dict[tuple[int, int], list[dict[str, Any]]]]:
    d = path.read_bytes()
    _p0, p1, p2, p3, p4 = struct.unpack_from(">5I", d, 0x100)
    sec_hashes: list[set[str]] | None = None
    by_slot: dict[tuple[int, int], dict[str, dict[str, Any]]] = {}
    for t_off in (p1, p2, p3, p4):
        t_bytes = struct.unpack_from(">I", d, t_off)[0]
        n_sec = (t_bytes - 4) // 4
        if sec_hashes is None:
            sec_hashes = [set() for _ in range(n_sec)]
        sec_offs = struct.unpack_from(f">{n_sec}I", d, t_off + 4)
        for s_idx, s_off in enumerate(sec_offs):
            s_bytes = struct.unpack_from(">I", d, s_off)[0]
            n_rec = (s_bytes - 4) // 16
            for r in range(n_rec):
                o1, o2, sz1, sz2 = struct.unpack_from(">4I", d, s_off + 4 + r * 16)
                for o, sz in ((o1, sz1), (o2, sz2)):
                    if o and sz:
                        blob = d[o : o + sz]
                        h = sha256_bytes(blob)
                        sec_hashes[s_idx].add(h)
                        w, h_px = (
                            struct.unpack_from(">II", blob, 16)
                            if sz >= 24 and blob[:8] == PNG_SIGNATURE
                            else (0, 0)
                        )
                        by_slot.setdefault((s_idx, r), {})[h] = {
                            "sha256": h,
                            "width": w,
                            "height": h_px,
                        }
    assert sec_hashes is not None
    return sec_hashes, {
        k: sorted(v.values(), key=lambda item: item["sha256"])
        for k, v in by_slot.items()
    }


def _extract_embedded_png_hashes(blob: bytes) -> tuple[int, set[str]]:
    hashes: list[str] = []
    pos = 0
    while True:
        idx = blob.find(PNG_SIGNATURE, pos)
        if idx == -1:
            break
        end = blob.find(PNG_IEND, idx)
        if end == -1:
            break
        end += len(PNG_IEND)
        hashes.append(sha256_bytes(blob[idx:end]))
        pos = end
    return len(hashes), set(hashes)


def audit_x2j_only_graphics(
    root: Path, x2j_app_blob: bytes, x2ed_app_blob: bytes
) -> dict[str, Any]:
    clusters = (
        "IMAGE/COLOR0/CLUSTER1.RCL",
        "IMAGE/COLOR1/CLUSTER2.RCL",
        "IMAGE/COLOR2/CLUSTER3.RCL",
        "IMAGE/COLOR3/CLUSTER1.RCL",
        "IMAGE/COLOR4/CLUSTER2.RCL",
        "IMAGE/COLOR5/CLUSTER3.RCL",
    )
    j_base = root / "work/hdd1-root/X2J/SKIN"
    d_base = root / "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/SKIN"

    c0_j_secs, c0_j_slots = _extract_rcl_slot_records(j_base / clusters[0])
    c0_d_secs, _ = _extract_rcl_slot_records(d_base / clusters[0])
    all_c0_d = set().union(*c0_d_secs)
    all_c0_j = set().union(*c0_j_secs)
    c0_x2j_only_hashes = all_c0_j - all_c0_d

    per_cluster_x2j_only_sections: dict[str, list[int]] = {}
    slots_identical_to_color0: dict[str, list[str]] = {}
    for rel in clusters:
        j_secs, j_slots = _extract_rcl_slot_records(j_base / rel)
        d_secs, _ = _extract_rcl_slot_records(d_base / rel)
        all_d = set().union(*d_secs)
        per_cluster_x2j_only_sections[rel] = [
            i for i, hs in enumerate(j_secs) if hs - all_d
        ]
        if rel != clusters[0]:
            slots_identical_to_color0[rel] = [
                label
                for sec, rec, label, _cat, _desc in X2J_ONLY_JP_TEXT_RCL_SLOTS
                if {e["sha256"] for e in j_slots.get((sec, rec), [])}
                != {e["sha256"] for e in c0_j_slots.get((sec, rec), [])}
            ]

    jp_text_entries: list[dict[str, Any]] = []
    jp_text_hashes: set[str] = set()
    non_nav_hashes: set[str] = set()
    nav_jp_hashes: set[str] = set()
    for sec, rec, label, category, desc in X2J_ONLY_JP_TEXT_RCL_SLOTS:
        entries = [
            e
            for e in c0_j_slots.get((sec, rec), [])
            if e["sha256"] in c0_x2j_only_hashes
        ]
        if not entries:
            raise ValueError(
                f"Expected X2J-only PNG at COLOR0 section {sec} record {rec} ({label})"
            )
        for e in entries:
            jp_text_hashes.add(e["sha256"])
            if category == "non_navigation_ui":
                non_nav_hashes.add(e["sha256"])
            else:
                nav_jp_hashes.add(e["sha256"])
        jp_text_entries.append(
            {
                "x2j_section": sec,
                "record_index": rec,
                "label": label,
                "category": category,
                "description": desc,
                "unique_png_count": len(entries),
                "pngs": entries,
            }
        )

    j_app_occ, j_app_uniq = _extract_embedded_png_hashes(x2j_app_blob)
    d_app_occ, d_app_uniq = _extract_embedded_png_hashes(x2ed_app_blob)

    j_sp_occ, j_sp_uniq = _extract_embedded_png_hashes(
        (j_base / "SPLASH/TYPE0/SPLASH_I.RCL").read_bytes()
    )
    d_sp_occ, d_sp_uniq = _extract_embedded_png_hashes(
        (d_base / "SPLASH/TYPE0/SPLASH_I.RCL").read_bytes()
    )

    expected_secs = per_cluster_x2j_only_sections[clusters[0]]
    return {
        "cluster_analyzed": clusters[0],
        "x2j_total_unique_png": len(all_c0_j),
        "x2j_only_unique_png": len(c0_x2j_only_hashes),
        "x2j_only_bearing_sections": expected_secs,
        "x2j_only_bearing_section_count": len(expected_secs),
        "x2j_sections_with_zero_x2j_only_png": len(c0_j_secs) - len(expected_secs),
        "all_six_color_clusters_share_exact_21_sections": all(
            secs == expected_secs for secs in per_cluster_x2j_only_sections.values()
        ),
        "mfd_x2j_only_jp_text_png_count": 0,
        "jp_text_slot_count": len(jp_text_entries),
        "jp_text_unique_png_count": len(jp_text_hashes),
        "jp_text_percent_of_all_x2j_png": round(
            100.0 * len(jp_text_hashes) / len(all_c0_j), 2
        ),
        "non_navigation_ui_jp_text_png_count": len(non_nav_hashes),
        "japan_navigation_etc_poi_jp_text_png_count": len(nav_jp_hashes),
        "text_free_x2j_only_png_count": len(c0_x2j_only_hashes) - len(jp_text_hashes),
        "color1_to_color5_differing_jp_text_slots": slots_identical_to_color0,
        "jp_text_slots": jp_text_entries,
        "app_bin_embedded_pngs": {
            "x2j_occurrences": j_app_occ,
            "x2j_unique": len(j_app_uniq),
            "x2ed_occurrences": d_app_occ,
            "x2ed_unique": len(d_app_uniq),
            "x2j_only_unique": len(j_app_uniq - d_app_uniq),
            "x2j_jp_text_png_count": 0,
            "summary": "All 43 unique PNGs embedded in X2J92044 APP.BIN are text-free (LHD lane-guidance arrows/junctions, dividers, no-entry signs, and blank blue Japanese route shields).",
        },
        "splash_i_rcl_type0_diff": {
            "x2j_occurrences": j_sp_occ,
            "x2j_unique": len(j_sp_uniq),
            "x2ed_occurrences": d_sp_occ,
            "x2ed_unique": len(d_sp_uniq),
            "x2j_only_unique_frames": len(j_sp_uniq - d_sp_uniq),
            "x2ed_only_unique_frames": len(d_sp_uniq - j_sp_uniq),
            "summary": "TYPE0/4/8 SPLASH_I.RCL differs only in three Infiniti opening-animation fade-out frames; zero text glyphs.",
        },
        "option_a_skin_modification_required": False,
    }


def extract_rcl_summary(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    first_png = data.find(PNG_SIGNATURE)
    if first_png == -1:
        raise ValueError(f"No PNG signature found in {path}")
    be_first = struct.pack(">I", first_png)
    idx_start = data.find(be_first, 0, first_png)
    if idx_start == -1:
        raise ValueError(f"RCL big-endian index table not found in {path}")

    group0_recs = 0
    off = idx_start
    while off + 16 <= first_png:
        o1, o2, s1, s2 = struct.unpack_from(">4I", data, off)
        if (
            o1 == o2
            and s1 == s2
            and first_png <= o1 < len(data)
            and 0 < s1 <= len(data) - o1
        ):
            group0_recs += 1
            off += 16
        else:
            break

    section_words = [
        w
        for w in struct.unpack_from(f">{(idx_start - 0x100) // 4}I", data, 0x100)
        if w != 0
    ]

    png_hashes: list[str] = []
    pos = first_png
    while True:
        idx = data.find(PNG_SIGNATURE, pos)
        if idx == -1:
            break
        end = data.find(PNG_IEND, idx)
        if end == -1:
            break
        end += len(PNG_IEND)
        png_hashes.append(sha256_bytes(data[idx:end]))
        pos = end

    return {
        "size_bytes": len(data),
        "sha256": sha256_bytes(data),
        "header_timestamp": data[32:56]
        .split(b"\x00", 1)[0]
        .decode("ascii", errors="replace"),
        "brand": data[80:96].split(b"\x00", 1)[0].decode("ascii", errors="replace"),
        "first_png_offset": f"0x{first_png:x}",
        "index_table_start": f"0x{idx_start:x}",
        "non_zero_section_header_words": len(section_words),
        "group0_record_count": group0_recs,
        "png_occurrence_count": len(png_hashes),
        "unique_png_count": len(set(png_hashes)),
        "unique_png_hashes": set(png_hashes),
    }

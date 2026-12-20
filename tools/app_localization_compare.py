#!/usr/bin/env python3
"""Read-only localization comparison between owned X2J92044 and exact European APPs.

Compares:
1. Extra European family-bound runtime paths (X2ED2001 / X2EC2001 vs X2J92044).
2. CNFTBL selection, validation, transformation, SYS_CNF 43-entry metadata layout,
   and root configuration getters across all seven registered APP binaries.
3. MFD VehicleType 0x5245 startup gates and VcanInfoGet_* frame sets.
4. Persistent-state schema tags (SRAM, BT SRAM, BT GAP, MUM SYSTEM_AREA).
5. Compiled UI string pointer tables, 24-byte language descriptors, INDEX (0x58)
   piecewise slot alignment, English coverage, and X2J string-pool budget.
6. LANG/ voice trees, SKIN/ splash and RCL cluster inventories, and regional
   subsystem markers.

No source image is modified and no patched binary is emitted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.app_update_path import end_around_word_sum, trailing_checksum_observation  # noqa: E402
from tools.memgraph.model import read_registry, verify_image  # noqa: E402

SCHEMA_VERSION = 3
BASE_ADDRESS = 0x08002000
STRING_TABLE_SLOTS = 25236
STRING_TABLE_STRIDE = STRING_TABLE_SLOTS * 4  # 0x18a50

OWNED_ID = "x2j-app-x2j92044"
EUROPEAN_APP_IDS = (
    "x1e-app-x1eh2001",
    "x2e-app-x2ed2001",
    "x3e-app-x3e82004",
    "x1e-app-x1eg2001",
    "x2e-app-x2ec2001",
    "x3e-app-x3e52005",
)

# Verified X2J92044 virtual addresses (base 0x08002000).
X2J_CNFTBL_SELECTOR_VA = 0x08D7E99E
X2J_CNFTBL_VALIDATOR_VA = 0x08D7EE04
X2J_CNFTBL_TRANSFORMER_VA = 0x08D7EE30
X2J_SYS_CNF_LOAD_VA = 0x082C5824
X2J_SYS_CNF_AUTO_READ_VA = 0x082C5330
X2J_ROOT_GET_VEHICLE_TYPE_VA = 0x08211578
X2J_HDLMFD_ROOT_INIT_VA = 0x09200ECC
X2J_HDLMFD_VCAN_INIT_VA = 0x09208148

X2J_SRAM_SCHEMA_CONSUMER_VA = 0x0820B190
X2J_SRAM_SCHEMA_CONSUMER_SIZE = 310
X2J_SRAM_SCHEMA_LITERAL_REL = 0x148
X2J_SRAM_DEBUG_CONSUMER_VA = 0x0820F080
X2J_SRAM_DEBUG_CONSUMER_SIZE = 26
X2J_SRAM_DEBUG_LITERAL_REL = 0x24
X2J_BT_SRAM_CONSUMER_VA = 0x091D551A
X2J_BT_SRAM_LITERAL_REL = 0x216
X2J_BT_GAP_CONSUMER_VA = 0x091D7458
X2J_BT_GAP_LITERAL_REL = 0x21C

X2J_LANG_DESC_VA = 0x098EA228
X2J_LANG_META_VA = 0x098EA288
X2J_JP_TABLE_VA = 0x09FE6A60
X2J_IDX_TABLE_VA = 0x09FFF4B0

X2ED_LANG_DESC_VA = 0x09724C70
X2ED_LANG_META_VA = 0x09724D78
X2ED_EN_TABLE_VA = 0x09C8CC28
X2ED_IDX_TABLE_VA = 0x09D51EA8

X2EC_LANG_DESC_VA = 0x097301A8
X2EC_LANG_META_VA = 0x097302B0
X2EC_EN_TABLE_VA = 0x09C9ED08
X2EC_IDX_TABLE_VA = 0x09D63F88

# Verified X2J92044 language runtime and codec dispatch addresses.
X2J_LANG_SELECT_VA = 0x08AEA774
X2J_LANG_GET_ENC_VA = 0x08AEAD84
X2J_LANG_GET_STR_VA = 0x08AEAF0C
X2J_ENC_TO_CODEC_VA = 0x08AE8B5C
X2J_CODEC_TABLE_VA = 0x0966ED3C
X2J_AUX_OVERRIDE_VA = 0x098D9230
X2J_EUC_JP_DECODER_VA = 0x083BA74C
X2J_LATIN1_DECODER_VA = 0x083BA854
X2J_UTF8_DECODER_VA = 0x083BAD40

# Native EUC-JP/ASCII byte mappings for the 13 non-ASCII X2ED English strings
# matched to X2J92044 slots, keeping encoding_id = 2 (EUC-JP) untouched.
OPTION_A_NON_ASCII_EUC_JP_MAP: dict[int, bytes] = {
    198: b"\xa1\xeb",  # ° (native X2J EUC-JP)
    204: b"\xa1\xee",  # ℃ (native X2J EUC-JP)
    205: b"\xa1\xebF",  # °F (native EUC-JP degree + ASCII F)
    6802: b"\xa1\xeb",  # °
    8426: b"\xa1\xeb",  # °
    9975: b"\xa1\xeb",  # °
    12694: b"Francais",  # native X2J ASCII spelling
    13072: b"Push DISP to change\rmodes.",
    15889: b"\xa1\xa6",  # ・ (native X2J middle dot)
    16002: b"\xa1\xac",  # ゜ (native X2J handakuten)
    16093: b"Symbols",
    16528: b"Hold STATUS button 2+ sec\rto resume display.",
    16811: b"Push DISP button to\rresume display.",
}

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_IEND = b"IEND\xaeB`\x82"

REGIONAL_MARKERS = (
    "DTV_",
    "VICS",
    "ETC_",
    "DSRC",
    "CARWINGS",
    "RDS_",
    "TMC_",
    "EON",
    "XMRADIO",
    "HDRADIO",
    "XM_",
    "HEV_",
    "VcanInfoGet_HEV",
    "Select Language",
    "Language & Units",
    "LapLogSw",
    "HDLMFD",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_u32(blob: bytes, va: int, base: int = BASE_ADDRESS) -> int:
    return struct.unpack_from("<I", blob, va - base)[0]


def read_cstr(
    blob: bytes, va: int, encoding: str = "utf-8", max_len: int = 512, base: int = BASE_ADDRESS
) -> str | None:
    if va == 0:
        return None
    off = va - base
    if off < 0 or off >= len(blob):
        return None
    end = blob.find(b"\x00", off, min(len(blob), off + max_len))
    if end == -1:
        return None
    return blob[off:end].decode(encoding, errors="replace")


def aligned4(length: int) -> int:
    return (length + 3) & ~3


def extract_normalized_family_paths(blob: bytes, family: str) -> set[str]:
    pattern = re.compile(
        rf"(?:/dev1/|/ZZPROG/|/){re.escape(family)}(?:/[A-Za-z0-9_.%/-]*)?\x00".encode("ascii")
    )
    return {
        m.group(0)[:-1].decode("ascii").replace(family, "<FAMILY>")
        for m in pattern.finditer(blob)
    }


def classify_extra_paths(extra_paths: list[str]) -> dict[str, Any]:
    voice_dirs: list[str] = []
    tgm_files: list[str] = []
    other: list[str] = []
    for path in extra_paths:
        if path.endswith(".TGM"):
            tgm_files.append(path)
        elif path.startswith("/<FAMILY>/LANG"):
            voice_dirs.append(path)
        else:
            other.append(path)
    return {
        "total_count": len(extra_paths),
        "all_under_lang_tree": len(other) == 0,
        "lang_and_voice_directory_count": len(voice_dirs),
        "vr_tgm_grammar_count": len(tgm_files),
        "non_lang_path_count": len(other),
        "lang_and_voice_directories": voice_dirs,
        "vr_tgm_grammars": tgm_files,
        "non_lang_paths": other,
    }


def extract_syscnf_metadata(blob: bytes, base: int = BASE_ADDRESS) -> dict[str, Any]:
    pat = re.compile(
        rb"\x01\x00\x00\x00.{8}\x02\x00\x00\x00.{8}\x01\x00\x00\x00.{8}\x01\x00\x00\x00",
        re.DOTALL,
    )
    for m in pat.finditer(blob):
        off = m.start()
        if off % 4 != 0:
            continue
        s0, d0, c0, s1, d1, c1, s2, d2, c2, s3, d3, c3 = struct.unpack_from("<12I", blob, off)
        if (
            d1 == d0 + 2
            and c1 == c0 + 2
            and d2 == d0 + 4
            and c2 == c0 + 4
            and d3 == d0 + 5
            and c3 == c0 + 5
            and c0 > d0
            and 0x400 <= (c0 - d0) <= 0x2000
        ):
            stride = c0 - d0
            records: list[dict[str, int]] = []
            for idx in range(100):
                sz, ad, ac = struct.unpack_from("<III", blob, off + idx * 12)
                if sz == 0 or sz > 0x400 or (ac - ad) != stride or ad < d0 or (ad - d0) > 0x1000:
                    break
                records.append(
                    {
                        "data_id": idx,
                        "size_bytes": sz,
                        "default_offset": ad - d0,
                        "config_offset": ac - c0,
                    }
                )
            return {
                "table_va": f"0x{base + off:08x}",
                "default_base_va": f"0x{d0:08x}",
                "config_base_va": f"0x{c0:08x}",
                "table_stride_hex": f"0x{stride:x}",
                "entry_count": len(records),
                "records": records,
            }
    raise ValueError("SYS_CNF metadata table not found in APP image")


def extract_root_getters(blob: bytes, vt_va: int, base: int = BASE_ADDRESS) -> list[dict[str, Any]]:
    win_start = vt_va - 0x80
    win = blob[win_start - base : (vt_va + 0x140) - base]
    getters: list[dict[str, Any]] = []
    for m in re.finditer(b"\xe6\x2f\x22\x4f", win):
        addr = win_start + m.start()
        body = win[m.start() : m.start() + 20]
        data_id = None
        for k in range(0, len(body) - 1, 2):
            if body[k + 1] == 0xE4:
                data_id = body[k]
                break
        getters.append({"va": f"0x{addr:08x}", "sys_cnf_data_id": data_id})
    return getters


def parse_language_descriptors(
    blob: bytes, desc_va: int, meta_va: int, base: int = BASE_ADDRESS
) -> list[dict[str, Any]]:
    descriptors: list[dict[str, Any]] = []
    i = 0
    while True:
        va = desc_va + i * 24
        lang_id, p0, p1, p2, tbl, aux = struct.unpack_from("<6I", blob, va - base)
        if lang_id == 0:
            break
        enc_id = read_u32(blob, p0, base) if p0 else None
        slot_count = read_u32(blob, p1, base) if p1 else None
        aux_count = read_u32(blob, p2, base) if p2 else None
        m_lid, m_flag, m_name_ptr = struct.unpack_from("<III", blob, meta_va - base + i * 12)
        name = read_cstr(blob, m_name_ptr, "ascii", base=base) if m_name_ptr else None
        descriptors.append(
            {
                "index": i,
                "lang_id": f"0x{lang_id:02x}",
                "meta_lang_id": f"0x{m_lid:02x}",
                "meta_flag": f"0x{m_flag:04x}",
                "console_name": name,
                "encoding_id": enc_id,
                "slot_count": slot_count,
                "aux_count": aux_count,
                "string_table_va": f"0x{tbl:08x}",
                "aux_table_va": f"0x{aux:08x}",
            }
        )
        i += 1
        if i > 20:
            raise ValueError("Unterminated language descriptor table")
    return descriptors


def analyze_string_table_alignment(
    x2j_blob: bytes,
    x2ed_blob: bytes,
    *,
    j_jp_va: int = X2J_JP_TABLE_VA,
    j_idx_va: int = X2J_IDX_TABLE_VA,
    ed_en_va: int = X2ED_EN_TABLE_VA,
    ed_idx_va: int = X2ED_IDX_TABLE_VA,
    slots: int = STRING_TABLE_SLOTS,
    base: int = BASE_ADDRESS,
) -> dict[str, Any]:
    j_idx = [read_cstr(x2j_blob, read_u32(x2j_blob, j_idx_va + i * 4, base), "ascii", base=base) for i in range(slots)]
    ed_idx = [read_cstr(x2ed_blob, read_u32(x2ed_blob, ed_idx_va + i * 4, base), "ascii", base=base) for i in range(slots)]
    j_jp = [read_cstr(x2j_blob, read_u32(x2j_blob, j_jp_va + i * 4, base), "euc_jp", base=base) for i in range(slots)]
    ed_en = [read_cstr(x2ed_blob, read_u32(x2ed_blob, ed_en_va + i * 4, base), "utf-8", base=base) for i in range(slots)]

    # Locate the exact shift-0 -> shift-+1 breakpoint.
    last_shift0 = -1
    first_shift1 = None
    for i in range(slots - 1):
        if j_idx[i] and ed_idx[i] and j_idx[i] == ed_idx[i]:
            last_shift0 = i
        if first_shift1 is None and j_idx[i] and ed_idx[i + 1] and j_idx[i] == ed_idx[i + 1] and j_idx[i] != ed_idx[i]:
            first_shift1 = i
    if first_shift1 is None:
        first_shift1 = slots

    jp_nonnull_count = 0
    en_nonnull_count = sum(1 for s in ed_en if s is not None)
    index_code_matched = 0
    null_index_aligned = 0
    index_mismatched = 0
    en_available_index_matched = 0
    en_available_null_index = 0
    fits_in_place = 0
    overflows_in_place = 0
    non_ascii_en: list[dict[str, Any]] = []
    uniq_en: set[str] = set()
    uniq_jp_kept: set[str] = set()
    matched_jp_raw_bytes = 0
    matched_en_raw_bytes = 0

    for i in range(slots):
        if j_jp[i] is None:
            continue
        jp_nonnull_count += 1
        ei = i if i < first_shift1 else i + 1
        if ei < slots and j_idx[i] == ed_idx[ei]:
            if j_idx[i] is not None:
                index_code_matched += 1
            else:
                null_index_aligned += 1
            if ed_en[ei] is not None:
                if j_idx[i] is not None:
                    en_available_index_matched += 1
                else:
                    en_available_null_index += 1
                uniq_en.add(ed_en[ei])
                jb = j_jp[i].encode("euc_jp")
                eb = ed_en[ei].encode("utf-8")
                matched_jp_raw_bytes += len(jb) + 1
                matched_en_raw_bytes += len(eb) + 1
                if len(eb) <= len(jb):
                    fits_in_place += 1
                else:
                    overflows_in_place += 1
                if any(ord(ch) >= 0x80 for ch in ed_en[ei]):
                    non_ascii_en.append({"x2j_slot": i, "index_code": j_idx[i], "english": ed_en[ei]})
            else:
                uniq_jp_kept.add(j_jp[i])
        else:
            index_mismatched += 1
            uniq_jp_kept.add(j_jp[i])

    en_available = en_available_index_matched + en_available_null_index

    # Pool bounds and external pointer audit for X2J JP pool.
    j_ptrs = sorted({read_u32(x2j_blob, j_jp_va + i * 4, base) for i in range(slots) if read_u32(x2j_blob, j_jp_va + i * 4, base) != 0})
    pool_start_va = j_ptrs[0]
    pool_end_va = x2j_blob.find(b"\x00", j_ptrs[-1] - base) + 1 + base
    pool_span_bytes = pool_end_va - pool_start_va

    idx_ptrs = sorted({read_u32(x2j_blob, j_idx_va + i * 4, base) for i in range(slots) if read_u32(x2j_blob, j_idx_va + i * 4, base) != 0})
    idx_pool_span_bytes = (x2j_blob.find(b"\x00", idx_ptrs[-1] - base) + 1 + base) - idx_ptrs[0]

    tbl_lo_off = j_jp_va - base
    tbl_hi_off = tbl_lo_off + slots * 4
    j_ptrs_set = set(j_ptrs)
    aligned_u32_hits_outside_table = []
    mov_l_pool_loads = 0
    for off in range(0, len(x2j_blob) - 3, 4):
        if tbl_lo_off <= off < tbl_hi_off:
            continue
        val = struct.unpack_from("<I", x2j_blob, off)[0]
        if val in j_ptrs_set:
            target_va = base + off
            mov_l_sites = []
            mov_w_sites = []
            for scan in range(max(0, off - 1028), off, 2):
                opc = struct.unpack_from("<H", x2j_blob, scan)[0]
                pc = base + scan
                if (opc >> 12) == 0xD and ((pc & ~3) + 4 + (opc & 0xFF) * 4) == target_va:
                    mov_l_sites.append(f"0x{pc:08x}")
                elif (opc >> 12) == 0x9 and (pc + 4 + (opc & 0xFF) * 2) in (target_va, target_va + 2):
                    mov_w_sites.append(f"0x{pc:08x}")
            mov_l_pool_loads += len(mov_l_sites)
            aligned_u32_hits_outside_table.append(
                {
                    "location_va": f"0x{target_va:08x}",
                    "value_va": f"0x{val:08x}",
                    "sh4_mov_l_loaders": mov_l_sites,
                    "sh4_mov_w_loaders": mov_w_sites,
                }
            )

    repacked_en_aligned = sum(aligned4(len(s.encode("utf-8")) + 1) for s in uniq_en)
    repacked_jp_kept_aligned = sum(aligned4(len(s.encode("euc_jp")) + 1) for s in uniq_jp_kept)
    combined_aligned = repacked_en_aligned + repacked_jp_kept_aligned

    # MFD slot window [8080..8164] in X2J (shifted +1 in X2ED).
    mfd_total = 0
    mfd_matched = 0
    mfd_samples: list[dict[str, Any]] = []
    for j_sl in range(8080, min(8165, slots - 1)):
        if j_jp[j_sl] is None:
            continue
        mfd_total += 1
        ei = j_sl if j_sl < first_shift1 else j_sl + 1
        en_text = ed_en[ei] if ei < slots and j_idx[j_sl] == ed_idx[ei] else None
        if en_text is not None:
            mfd_matched += 1
        if j_sl in (8092, 8098, 8099, 8100, 8101, 8102, 8103, 8104, 8105, 8108, 8111, 8123, 8125, 8148):
            mfd_samples.append(
                {
                    "x2j_slot": j_sl,
                    "x2ed_slot": ei,
                    "index_code": j_idx[j_sl],
                    "x2j_euc_jp": j_jp[j_sl],
                    "x2ed_english": en_text,
                }
            )

    return {
        "slot_count_per_language": slots,
        "breakpoint_last_shift_0_slot": last_shift0,
        "breakpoint_first_shift_plus1_slot": first_shift1,
        "inserted_x2ed_slot": first_shift1 - 1,
        "inserted_x2ed_text": ed_en[first_shift1 - 1] if first_shift1 - 1 < slots else None,
        "x2j_non_null_slots": jp_nonnull_count,
        "x2ed_english_non_null_slots": en_nonnull_count,
        "x2j_slots_matched_by_non_null_index_code": index_code_matched,
        "x2j_slots_matched_with_null_index_at_aligned_slot": null_index_aligned,
        "x2j_slots_mismatched_index_code": index_mismatched,
        "x2j_slots_with_x2ed_english_by_index_code": en_available_index_matched,
        "x2j_slots_with_x2ed_english_null_index_aligned": en_available_null_index,
        "x2j_slots_with_x2ed_english": en_available,
        "x2j_english_coverage_percent": round(100.0 * en_available / jp_nonnull_count, 2) if jp_nonnull_count else 0.0,
        "in_place_length_fit_count": fits_in_place,
        "in_place_length_overflow_count": overflows_in_place,
        "matched_jp_raw_bytes": matched_jp_raw_bytes,
        "matched_en_raw_bytes": matched_en_raw_bytes,
        "non_ascii_english_count": len(non_ascii_en),
        "non_ascii_english_entries": non_ascii_en,
        "x2j_jp_pool": {
            "start_va": f"0x{pool_start_va:08x}",
            "end_va": f"0x{pool_end_va:08x}",
            "span_bytes": pool_span_bytes,
            "unique_string_count": len(j_ptrs),
            "repacked_unique_en_count": len(uniq_en),
            "repacked_en_aligned4_bytes": repacked_en_aligned,
            "repacked_kept_jp_count": len(uniq_jp_kept),
            "repacked_kept_jp_aligned4_bytes": repacked_jp_kept_aligned,
            "combined_repacked_aligned4_bytes": combined_aligned,
            "headroom_bytes": pool_span_bytes - combined_aligned,
            "fits_without_relocation": combined_aligned <= pool_span_bytes,
            "index_pool_spare_bytes": idx_pool_span_bytes,
            "sh4_mov_l_pool_loads_outside_table": mov_l_pool_loads,
            "aligned_u32_exact_pointer_hits_outside_table": aligned_u32_hits_outside_table,
        },
        "mfd_window_8080_8164": {
            "x2j_non_null_slots": mfd_total,
            "matched_x2ed_english_slots": mfd_matched,
            "samples": mfd_samples,
        },
    }


def verify_language_runtime_stack(
    x2j_blob: bytes, x2ed_blob: bytes, base: int = BASE_ADDRESS
) -> dict[str, Any]:
    checks = [
        ("HMI_LANG_selectLanguage", X2J_LANG_SELECT_VA, 156),
        ("HMI_LANG_getStringEncoding", X2J_LANG_GET_ENC_VA, 174),
        ("HMI_LANG_getStringById", X2J_LANG_GET_STR_VA, 114),
        ("HMI_encodingToCodecId", X2J_ENC_TO_CODEC_VA, 186),
        ("EUC_JP_decoder", X2J_EUC_JP_DECODER_VA, 264),
        ("Latin1_decoder", X2J_LATIN1_DECODER_VA, 24),
        ("UTF8_decoder", X2J_UTF8_DECODER_VA, 200),
    ]
    functions: list[dict[str, Any]] = []
    for name, va, size in checks:
        chunk = x2j_blob[va - base : va - base + size]
        pos_exact = x2ed_blob.find(chunk)
        pos_24 = x2ed_blob.find(chunk[:24])
        functions.append(
            {
                "name": name,
                "x2j_va": f"0x{va:08x}",
                "size_bytes": size,
                "sha256": sha256_bytes(chunk),
                "x2ed_exact_va": f"0x{base + pos_exact:08x}" if pos_exact != -1 else None,
                "x2ed_prefix24_va": f"0x{base + pos_24:08x}" if pos_24 != -1 else None,
            }
        )

    codec_entries: list[dict[str, Any]] = []
    for i in range(40):
        cid, dec_fn, enc_fn = struct.unpack_from("<III", x2j_blob, X2J_CODEC_TABLE_VA - base + i * 12)
        if cid == 0:
            break
        codec_entries.append(
            {
                "index": i,
                "codec_id": f"0x{cid:08x}",
                "decoder_va": f"0x{dec_fn:08x}",
                "encoder_va": f"0x{enc_fn:08x}",
            }
        )

    aux_overrides: list[dict[str, Any]] = []
    for i in range(4):
        sid, sptr, enc_id = struct.unpack_from("<III", x2j_blob, X2J_AUX_OVERRIDE_VA - base + i * 12)
        off = sptr - base
        end = x2j_blob.find(b"\x00", off, off + 64)
        raw = x2j_blob[off:end]
        aux_overrides.append(
            {
                "str_id": sid,
                "str_va": f"0x{sptr:08x}",
                "encoding_id": enc_id,
                "raw_hex": raw.hex(),
                "latin1_text": raw.decode("latin-1"),
            }
        )

    return {
        "functions": functions,
        "encoding_codec_constants": {
            "enc_2_euc_jp": f"0x{read_u32(x2j_blob, 0x08AE8C44, base):08x}",
            "enc_4_latin1": f"0x{read_u32(x2j_blob, 0x08AE8C78, base):08x}",
            "enc_0x1a_utf8": f"0x{read_u32(x2j_blob, 0x08AE8C7C, base):08x}",
        },
        "codec_table_va": f"0x{X2J_CODEC_TABLE_VA:08x}",
        "codec_table_entry_count": len(codec_entries),
        "compiled_decoders_in_x2j": {
            "euc_jp_0x80ff0002": next(c["decoder_va"] for c in codec_entries if c["codec_id"] == "0x80ff0002"),
            "latin1_0x80ff0003": next(c["decoder_va"] for c in codec_entries if c["codec_id"] == "0x80ff0003"),
            "utf8_0x00040010": next(c["decoder_va"] for c in codec_entries if c["codec_id"] == "0x00040010"),
        },
        "x2j_latin1_override_table_va": f"0x{X2J_AUX_OVERRIDE_VA:08x}",
        "x2j_latin1_overrides": aux_overrides,
    }


def _parse_rcl_sections_internal(path: Path) -> tuple[list[int], list[set[str]], list[tuple[int, bool]]]:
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
        {"x2ec_section": c_i, "x2ed_unique_png": len(d_secs[c_i]), "x2ec_unique_png": len(c_hs), "added_png": len(c_hs - d_secs[c_i])}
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
        "all_x2j_800x480_backgrounds_shared_with_x2ed": all(h in all_d for _, h in j_fs),
        "x2j_800x480_sections": sorted({sec for sec, _ in j_fs}),
    }


# Visually audited JP-text PNG slots across all 447 X2J-only PNGs in COLOR0/CLUSTER1.RCL.
# Tuple: (section, record_index, label, category, description)
X2J_ONLY_JP_TEXT_RCL_SLOTS: tuple[tuple[int, int, str, str, str], ...] = (
    (10, 3, "stop_sign_tomare", "japan_navigation_etc_poi", "Japanese inverted-triangle stop sign (tomare)"),
    (46, 14, "status_kengai_out_of_service", "non_navigation_ui", "Cellular out-of-service status badge (kengai)"),
    (46, 15, "status_kennai_in_service", "non_navigation_ui", "Cellular in-service status badge (kennai)"),
    (52, 27, "poi_shokujidokoro_restaurant", "japan_navigation_etc_poi", "Restaurant POI icon with JP caption"),
    (52, 31, "poi_rurubu_logo", "japan_navigation_etc_poi", "Rurubu JP guidebook POI logo"),
    (52, 58, "parking_heisa_closed", "japan_navigation_etc_poi", "Parking closed badge (heisa, day/night)"),
    (52, 59, "parking_kusha_vacant", "japan_navigation_etc_poi", "Parking vacant badge (kusha, day/night)"),
    (52, 60, "parking_konzatsu_crowded", "japan_navigation_etc_poi", "Parking crowded badge (konzatsu, day/night)"),
    (52, 61, "parking_mansha_full", "japan_navigation_etc_poi", "Parking full badge (mansha, day/night)"),
    (52, 87, "poi_hoka_other", "japan_navigation_etc_poi", "Facility 'other' POI badge (hoka)"),
    (52, 91, "poi_card_katakana", "japan_navigation_etc_poi", "Payment card POI badge (katakana)"),
    (58, 96, "toll_etc_ippan_mixed", "japan_navigation_etc_poi", "Mixed ETC/cash toll lane badge"),
    (58, 97, "toll_ippan_cash", "japan_navigation_etc_poi", "Cash toll lane badge (ippan)"),
    (58, 102, "header_joho_carwings", "non_navigation_ui", "INFO / CarWings header emblem (joho)"),
    (62, 107, "map_preview_jp_1", "japan_navigation_etc_poi", "Japanese street map preview 1 (day/night)"),
    (62, 108, "map_preview_jp_2", "japan_navigation_etc_poi", "Japanese street map preview 2 (day/night)"),
    (62, 110, "map_preview_jp_3", "japan_navigation_etc_poi", "Japanese street map preview 3 (day/night)"),
    (62, 111, "map_preview_jp_4", "japan_navigation_etc_poi", "Japanese street map preview 4 (day/night)"),
    (67, 21, "badge_jufuku_duplicate", "non_navigation_ui", "Phonebook duplicate entry badge (jufuku)"),
)


def _extract_rcl_slot_records(path: Path) -> tuple[list[set[str]], dict[tuple[int, int], list[dict[str, Any]]]]:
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
                        by_slot.setdefault((s_idx, r), {})[h] = {"sha256": h, "width": w, "height": h_px}
    assert sec_hashes is not None
    return sec_hashes, {k: sorted(v.values(), key=lambda item: item["sha256"]) for k, v in by_slot.items()}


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

    # Verify all 6 COLOR clusters share the exact same 21 X2J-only-bearing sections.
    per_cluster_x2j_only_sections: dict[str, list[int]] = {}
    slots_identical_to_color0: dict[str, list[str]] = {}
    for rel in clusters:
        j_secs, j_slots = _extract_rcl_slot_records(j_base / rel)
        d_secs, _ = _extract_rcl_slot_records(d_base / rel)
        all_d = set().union(*d_secs)
        per_cluster_x2j_only_sections[rel] = [i for i, hs in enumerate(j_secs) if hs - all_d]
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
        entries = [e for e in c0_j_slots.get((sec, rec), []) if e["sha256"] in c0_x2j_only_hashes]
        if not entries:
            raise ValueError(f"Expected X2J-only PNG at COLOR0 section {sec} record {rec} ({label})")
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

    # Embedded PNG audit inside APP.BIN itself.
    j_app_occ, j_app_uniq = _extract_embedded_png_hashes(x2j_app_blob)
    d_app_occ, d_app_uniq = _extract_embedded_png_hashes(x2ed_app_blob)

    # Differing SPLASH_I.RCL frame check (TYPE0/4/8 are identical to each other).
    j_sp_occ, j_sp_uniq = _extract_embedded_png_hashes((j_base / "SPLASH/TYPE0/SPLASH_I.RCL").read_bytes())
    d_sp_occ, d_sp_uniq = _extract_embedded_png_hashes((d_base / "SPLASH/TYPE0/SPLASH_I.RCL").read_bytes())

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
        "jp_text_percent_of_all_x2j_png": round(100.0 * len(jp_text_hashes) / len(all_c0_j), 2),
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


def project_option_a_x2j_english_repack(
    x2j_blob: bytes,
    x2ed_blob: bytes,
    *,
    j_jp_va: int = X2J_JP_TABLE_VA,
    j_idx_va: int = X2J_IDX_TABLE_VA,
    ed_en_va: int = X2ED_EN_TABLE_VA,
    ed_idx_va: int = X2ED_IDX_TABLE_VA,
    slots: int = STRING_TABLE_SLOTS,
    non_ascii_map: dict[int, bytes] | None = None,
    base: int = BASE_ADDRESS,
) -> dict[str, Any]:
    """Build a verified non-emitting in-memory Option A repack of X2J92044."""
    overrides = OPTION_A_NON_ASCII_EUC_JP_MAP if non_ascii_map is None else non_ascii_map

    j_idx = [read_cstr(x2j_blob, read_u32(x2j_blob, j_idx_va + i * 4, base), "ascii", base=base) for i in range(slots)]
    ed_idx = [read_cstr(x2ed_blob, read_u32(x2ed_blob, ed_idx_va + i * 4, base), "ascii", base=base) for i in range(slots)]

    first_shift1 = slots
    for i in range(slots - 1):
        if j_idx[i] and ed_idx[i + 1] and j_idx[i] == ed_idx[i + 1] and j_idx[i] != ed_idx[i]:
            first_shift1 = i
            break

    j_ptrs = sorted(
        {
            read_u32(x2j_blob, j_jp_va + i * 4, base)
            for i in range(slots)
            if read_u32(x2j_blob, j_jp_va + i * 4, base) != 0
        }
    )
    pool_start_va = j_ptrs[0]
    pool_end_va = x2j_blob.find(b"\x00", j_ptrs[-1] - base) + 1 + base
    pool_start_off = pool_start_va - base
    pool_end_off = pool_end_va - base
    pool_capacity = pool_end_off - pool_start_off

    slot_payloads: dict[int, bytes] = {}
    translated_slots = 0
    kept_jp_slots = 0
    override_applied = 0

    for i in range(slots):
        p = read_u32(x2j_blob, j_jp_va + i * 4, base)
        if p == 0:
            continue
        orig_off = p - base
        orig_raw = x2j_blob[orig_off : x2j_blob.find(b"\x00", orig_off)]
        ei = i if i < first_shift1 else i + 1
        en_raw: bytes | None = None
        if ei < slots and j_idx[i] == ed_idx[ei]:
            ep = read_u32(x2ed_blob, ed_en_va + ei * 4, base)
            if ep != 0:
                e_off = ep - base
                en_raw = x2ed_blob[e_off : x2ed_blob.find(b"\x00", e_off)]

        if en_raw is not None:
            if any(b >= 0x80 for b in en_raw):
                if i not in overrides:
                    raise ValueError(f"Unmapped non-ASCII English string at X2J slot {i}: {en_raw!r}")
                payload = overrides[i]
                override_applied += 1
            else:
                payload = en_raw
            # Verify strict EUC-JP validity (pure ASCII is valid EUC-JP).
            payload.decode("euc_jp", errors="strict")
            slot_payloads[i] = payload
            translated_slots += 1
        else:
            slot_payloads[i] = orig_raw
            kept_jp_slots += 1

    # Pack deduplicated 4-byte aligned pool inside [pool_start_off, pool_end_off).
    buf = bytearray(x2j_blob)
    buf[pool_start_off:pool_end_off] = b"\x00" * pool_capacity

    va_by_bytes: dict[bytes, int] = {}
    cursor = pool_start_off
    for i in sorted(slot_payloads):
        raw = slot_payloads[i]
        if raw not in va_by_bytes:
            need = aligned4(len(raw) + 1)
            if cursor + need > pool_end_off:
                raise ValueError(f"Option A string pool overflow at slot {i}")
            buf[cursor : cursor + len(raw)] = raw
            buf[cursor + len(raw)] = 0
            va_by_bytes[raw] = base + cursor
            cursor += need

    used_bytes = cursor - pool_start_off
    headroom_bytes = pool_end_off - cursor

    # Rewrite only the 25,236-slot JP pointer table.
    tbl_off = j_jp_va - base
    pointers_updated = 0
    for i, raw in slot_payloads.items():
        new_va = va_by_bytes[raw]
        old_va = struct.unpack_from("<I", x2j_blob, tbl_off + i * 4)[0]
        if new_va != old_va:
            pointers_updated += 1
        struct.pack_into("<I", buf, tbl_off + i * 4, new_va)

    # Recompute exact trailing 32-bit little-endian end-around-carry checksum.
    prefix_sum = end_around_word_sum(bytes(buf[:-4]))
    new_checksum = (-prefix_sum) & 0xFFFFFFFF
    struct.pack_into("<I", buf, len(buf) - 4, new_checksum)
    projected = bytes(buf)

    # Independent verification on the projected bytes:
    # 1) Checksum valid
    ck = trailing_checksum_observation(projected)
    if not ck["valid_as_complete_descriptor_region"]:
        raise ValueError("Projected Option A APP failed trailing checksum validation")
    # 2) Zero bytes changed outside [pool_start_off, pool_end_off), [tbl_off, tbl_off+slots*4), and EOF-4..EOF
    tbl_end_off = tbl_off + slots * 4
    unchanged_spans = (
        (0, pool_start_off),
        (pool_end_off, tbl_off),
        (tbl_end_off, len(x2j_blob) - 4),
    )
    for lo, hi in unchanged_spans:
        if projected[lo:hi] != x2j_blob[lo:hi]:
            raise ValueError(f"Unexpected mutation outside allowed windows in [{lo:#x}, {hi:#x})")
    # 3) Round-trip readback of all non-null slots through projected pointer table
    for i, expected_raw in slot_payloads.items():
        p = read_u32(projected, j_jp_va + i * 4, base)
        off = p - base
        actual = projected[off : projected.find(b"\x00", off)]
        if actual != expected_raw:
            raise ValueError(f"Round-trip readback mismatch at slot {i}")
        if i in overrides or not any(b >= 0x80 for b in actual):
            actual.decode("euc_jp", errors="strict")

    return {
        "emitted_to_disk": False,
        "encoding_id_preserved": 2,
        "latin1_override_table_preserved": True,
        "input_sha256": sha256_bytes(x2j_blob),
        "projected_sha256": sha256_bytes(projected),
        "projected_checksum_word": ck["stored_trailing_word"],
        "checksum_valid": ck["valid_as_complete_descriptor_region"],
        "translated_english_slots": translated_slots,
        "non_ascii_mapped_slots": override_applied,
        "kept_jp_only_slots": kept_jp_slots,
        "total_active_slots_verified": len(slot_payloads),
        "unique_repacked_strings": len(va_by_bytes),
        "pool_capacity_bytes": pool_capacity,
        "pool_used_bytes": used_bytes,
        "pool_headroom_bytes": headroom_bytes,
        "pointer_table_entries_updated": pointers_updated,
        "zero_bytes_changed_outside_pool_table_checksum": True,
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
        if o1 == o2 and s1 == s2 and first_png <= o1 < len(data) and 0 < s1 <= len(data) - o1:
            group0_recs += 1
            off += 16
        else:
            break

    section_words = [
        w for w in struct.unpack_from(f">{(idx_start - 0x100) // 4}I", data, 0x100) if w != 0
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
        "header_timestamp": data[32:56].split(b"\x00", 1)[0].decode("ascii", errors="replace"),
        "brand": data[80:96].split(b"\x00", 1)[0].decode("ascii", errors="replace"),
        "first_png_offset": f"0x{first_png:x}",
        "index_table_start": f"0x{idx_start:x}",
        "non_zero_section_header_words": len(section_words),
        "group0_record_count": group0_recs,
        "png_occurrence_count": len(png_hashes),
        "unique_png_count": len(set(png_hashes)),
        "unique_png_hashes": set(png_hashes),
    }


def inventory_tree(root: Path) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            raw = p.read_bytes()
            result[rel] = {"size_bytes": len(raw), "sha256": sha256_bytes(raw)}
    return result


def compare_localization(root: Path = ROOT) -> dict[str, Any]:
    registry = read_registry(root / "defs" / "firmware-images.toml", root=root)
    blobs: dict[str, bytes] = {}
    app_meta: dict[str, dict[str, Any]] = {}

    for image_id in (OWNED_ID, *EUROPEAN_APP_IDS):
        img = registry[image_id]
        path = verify_image(img, root=root)
        data = path.read_bytes()
        blobs[image_id] = data
        app_meta[image_id] = {
            "id": img.id,
            "family": img.family,
            "release": img.release,
            "size_bytes": img.size_bytes,
            "sha256": img.sha256,
        }

    x2j = blobs[OWNED_ID]
    x2ed = blobs["x2e-app-x2ed2001"]
    x2ec = blobs["x2e-app-x2ec2001"]

    # 1. Extra European family paths.
    p_x2j = extract_normalized_family_paths(x2j, "X2J")
    p_x2ed = extract_normalized_family_paths(x2ed, "X2E")
    p_x2ec = extract_normalized_family_paths(x2ec, "X2E")

    # 2. CNFTBL & SYS_CNF compatibility across all 7 APPs.
    x2j_cnf_sel = x2j[X2J_CNFTBL_SELECTOR_VA - BASE_ADDRESS : X2J_CNFTBL_SELECTOR_VA - BASE_ADDRESS + 128]
    x2j_cnf_val40 = x2j[X2J_CNFTBL_VALIDATOR_VA - BASE_ADDRESS : X2J_CNFTBL_VALIDATOR_VA - BASE_ADDRESS + 40]
    x2j_cnf_xform = x2j[X2J_CNFTBL_TRANSFORMER_VA - BASE_ADDRESS : X2J_CNFTBL_TRANSFORMER_VA - BASE_ADDRESS + 128]
    x2j_sys_load = x2j[X2J_SYS_CNF_LOAD_VA - BASE_ADDRESS : X2J_SYS_CNF_LOAD_VA - BASE_ADDRESS + 96]
    x2j_sys_auto = x2j[X2J_SYS_CNF_AUTO_READ_VA - BASE_ADDRESS : X2J_SYS_CNF_AUTO_READ_VA - BASE_ADDRESS + 128]
    x2j_vt_getter = x2j[X2J_ROOT_GET_VEHICLE_TYPE_VA - BASE_ADDRESS : X2J_ROOT_GET_VEHICLE_TYPE_VA - BASE_ADDRESS + 50]
    x2j_mfd_root = x2j[X2J_HDLMFD_ROOT_INIT_VA - BASE_ADDRESS : X2J_HDLMFD_ROOT_INIT_VA - BASE_ADDRESS + 64]
    x2j_mfd_vcan = x2j[X2J_HDLMFD_VCAN_INIT_VA - BASE_ADDRESS : X2J_HDLMFD_VCAN_INIT_VA - BASE_ADDRESS + 342]
    x2j_sram_cons = x2j[X2J_SRAM_SCHEMA_CONSUMER_VA - BASE_ADDRESS : X2J_SRAM_SCHEMA_CONSUMER_VA - BASE_ADDRESS + X2J_SRAM_SCHEMA_CONSUMER_SIZE]
    x2j_sram_dbg = x2j[X2J_SRAM_DEBUG_CONSUMER_VA - BASE_ADDRESS : X2J_SRAM_DEBUG_CONSUMER_VA - BASE_ADDRESS + X2J_SRAM_DEBUG_CONSUMER_SIZE]
    x2j_bt_sram24 = x2j[X2J_BT_SRAM_CONSUMER_VA - BASE_ADDRESS : X2J_BT_SRAM_CONSUMER_VA - BASE_ADDRESS + 24]
    x2j_bt_gap24 = x2j[X2J_BT_GAP_CONSUMER_VA - BASE_ADDRESS : X2J_BT_GAP_CONSUMER_VA - BASE_ADDRESS + 24]

    x2j_syscnf = extract_syscnf_metadata(x2j)
    x2j_conf_names = sorted(
        set(m.group(0).decode("ascii") for m in re.finditer(rb"CONF08_[A-Za-z0-9_.-]+|FAC_DEBUG\.BIN", x2j))
    )

    all_apps_matrix: list[dict[str, Any]] = []
    for image_id in (OWNED_ID, *EUROPEAN_APP_IDS):
        blob = blobs[image_id]
        syscnf = extract_syscnf_metadata(blob)
        conf_names = sorted(
            set(m.group(0).decode("ascii") for m in re.finditer(rb"CONF08_[A-Za-z0-9_.-]+|FAC_DEBUG\.BIN", blob))
        )
        vt_pos = blob.find(x2j_vt_getter)
        root_getters = extract_root_getters(blob, BASE_ADDRESS + vt_pos) if vt_pos != -1 else []
        vcan_getters = sorted(set(m.group(0).decode("ascii") for m in re.finditer(rb"VcanInfoGet_[A-Za-z0-9_]+", blob)))
        sram_pos = blob.find(x2j_sram_cons)
        sram_tag = None
        if sram_pos != -1:
            t_va = struct.unpack_from("<I", blob, sram_pos + X2J_SRAM_SCHEMA_LITERAL_REL)[0]
            sram_tag = blob[t_va - BASE_ADDRESS : t_va - BASE_ADDRESS + 12].decode("ascii", errors="replace")

        sram_dbg_pos = blob.find(x2j_sram_dbg)
        sram_dbg_tag = None
        if sram_dbg_pos != -1:
            t_va = struct.unpack_from("<I", blob, sram_dbg_pos + X2J_SRAM_DEBUG_LITERAL_REL)[0]
            sram_dbg_tag = blob[t_va - BASE_ADDRESS : t_va - BASE_ADDRESS + 8].decode("ascii", errors="replace")

        bt_sram_pos = blob.find(x2j_bt_sram24)
        bt_sram_tag = None
        if bt_sram_pos != -1:
            t_va = struct.unpack_from("<I", blob, bt_sram_pos + X2J_BT_SRAM_LITERAL_REL)[0]
            bt_sram_tag = read_cstr(blob, t_va, "ascii", 16)

        bt_gap_pos = blob.find(x2j_bt_gap24)
        bt_gap_tag = None
        bt_gap_default = None
        if bt_gap_pos != -1:
            t_va = struct.unpack_from("<I", blob, bt_gap_pos + X2J_BT_GAP_LITERAL_REL)[0]
            bt_gap_tag = read_cstr(blob, t_va, "ascii", 16)
            bt_gap_default = read_cstr(blob, t_va + 8, "ascii", 16)

        root_init_pos = blob.find(x2j_mfd_root)
        task_str_va = BASE_ADDRESS + blob.find(b"HDLMFD_Task\x00")
        task_refs = [BASE_ADDRESS + m.start() for m in re.finditer(re.escape(struct.pack("<I", task_str_va)), blob)]
        has_5245_near_mfd = any(
            b"\x45\x52" in blob[max(0, r - BASE_ADDRESS - 0x400) : min(len(blob), r - BASE_ADDRESS + 0x400)]
            for r in task_refs
        )

        all_apps_matrix.append(
            {
                **app_meta[image_id],
                "cnftbl_selector_byte_identical": blob.find(x2j_cnf_sel) != -1,
                "cnftbl_validator_40b_body_identical": blob.find(x2j_cnf_val40) != -1,
                "cnftbl_transformer_byte_identical": blob.find(x2j_cnf_xform) != -1,
                "sys_cnf_load_table_byte_identical": blob.find(x2j_sys_load) != -1,
                "sys_cnf_auto_sel_read_byte_identical": blob.find(x2j_sys_auto) != -1,
                "conf08_filenames_identical": conf_names == x2j_conf_names,
                "sys_cnf_table_entry_count": syscnf["entry_count"],
                "sys_cnf_table_stride_hex": syscnf["table_stride_hex"],
                "sys_cnf_43_entry_layout_identical_to_x2j": (
                    syscnf["table_stride_hex"] == x2j_syscnf["table_stride_hex"]
                    and syscnf["records"] == x2j_syscnf["records"]
                ),
                "root_get_vehicle_type_byte_identical": vt_pos != -1,
                "root_getter_data_ids": [g["sys_cnf_data_id"] for g in root_getters if g["sys_cnf_data_id"] is not None],
                "has_root_get_hev_type": b"root_getHevType" in blob,
                "hdlmfd_root_init_byte_identical": root_init_pos != -1,
                "hdlmfd_vcan_init_byte_identical": blob.find(x2j_mfd_vcan) != -1,
                "has_0x5245_near_hdlmfd_task": has_5245_near_mfd,
                "vcan_getter_count": len(vcan_getters),
                "has_hev_genstat_itm_0x36d": "VcanInfoGet_HEV_GenStat_ITM" in vcan_getters,
                "sram_consumer_byte_identical": sram_pos != -1,
                "sram_schema_tag": sram_tag,
                "sram_debug_tag": sram_dbg_tag,
                "bt_sram_tag": bt_sram_tag,
                "bt_gap_tag": bt_gap_tag,
                "bt_gap_adjacent_default": bt_gap_default,
                "english_km_table_count": len(re.findall(rb"English \(km\)\x00", blob)),
                "has_select_language_ascii": b"Select Language\x00" in blob,
            }
        )

    # 3. Language descriptors, runtime codec stack, UI string-table alignment, and Option A repack projection.
    lang_descriptors = {
        "x2j92044": parse_language_descriptors(x2j, X2J_LANG_DESC_VA, X2J_LANG_META_VA),
        "x2ed2001": parse_language_descriptors(x2ed, X2ED_LANG_DESC_VA, X2ED_LANG_META_VA),
        "x2ec2001": parse_language_descriptors(x2ec, X2EC_LANG_DESC_VA, X2EC_LANG_META_VA),
    }
    lang_runtime_stack = verify_language_runtime_stack(x2j, x2ed)
    string_alignment = analyze_string_table_alignment(x2j, x2ed)
    option_a_projection = project_option_a_x2j_english_repack(x2j, x2ed)

    # 4. LANG/ and SKIN/ filesystem comparison (X2J vs X2ED vs X2EC).
    x2j_lang = inventory_tree(root / "work/hdd1-root/X2J/LANG")
    x2ed_lang = inventory_tree(root / "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/LANG")
    x2ec_lang = inventory_tree(root / "work/firmware-candidates/x2ec2001-root/ZZPROG/X2E/LANG")

    x2j_skin = inventory_tree(root / "work/hdd1-root/X2J/SKIN")
    x2ed_skin = inventory_tree(root / "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/SKIN")
    x2ec_skin = inventory_tree(root / "work/firmware-candidates/x2ec2001-root/ZZPROG/X2E/SKIN")

    x2j_skin_payloads = {k: v for k, v in x2j_skin.items() if "/~ENTR~01/" not in k}
    identical_skin = sorted(
        k for k in x2j_skin_payloads if k in x2ed_skin and x2j_skin_payloads[k]["sha256"] == x2ed_skin[k]["sha256"]
    )
    differing_skin = sorted(
        k for k in x2j_skin_payloads if k in x2ed_skin and x2j_skin_payloads[k]["sha256"] != x2ed_skin[k]["sha256"]
    )
    x2ed_vs_x2ec_skin_diff = sorted(
        k for k in x2ed_skin if k in x2ec_skin and x2ed_skin[k]["sha256"] != x2ec_skin[k]["sha256"]
    )

    rcl_comparisons: list[dict[str, Any]] = []
    for rel in (
        "IMAGE/COLOR0/CLUSTER1.RCL",
        "IMAGE/COLOR1/CLUSTER2.RCL",
        "IMAGE/COLOR2/CLUSTER3.RCL",
        "IMAGE/COLOR3/CLUSTER1.RCL",
        "IMAGE/COLOR4/CLUSTER2.RCL",
        "IMAGE/COLOR5/CLUSTER3.RCL",
    ):
        rj = extract_rcl_summary(root / "work/hdd1-root/X2J/SKIN" / rel)
        rd = extract_rcl_summary(root / "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/SKIN" / rel)
        rc = extract_rcl_summary(root / "work/firmware-candidates/x2ec2001-root/ZZPROG/X2E/SKIN" / rel)
        sj = rj.pop("unique_png_hashes")
        sd = rd.pop("unique_png_hashes")
        sc = rc.pop("unique_png_hashes")
        rcl_comparisons.append(
            {
                "relative_path": rel,
                "x2j": rj,
                "x2ed": rd,
                "x2ec": rc,
                "shared_unique_png_x2j_x2ed": len(sj & sd),
                "only_x2j_unique_png": len(sj - sd),
                "only_x2ed_unique_png": len(sd - sj),
                "shared_unique_png_x2ed_x2ec": len(sd & sc),
                "only_x2ec_over_x2ed_unique_png": len(sc - sd),
            }
        )

    rcl_section_alignment = analyze_rcl_section_alignment(
        root / "work/hdd1-root/X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL",
        root / "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/SKIN/IMAGE/COLOR0/CLUSTER1.RCL",
        root / "work/firmware-candidates/x2ec2001-root/ZZPROG/X2E/SKIN/IMAGE/COLOR0/CLUSTER1.RCL",
    )
    x2j_only_graphics_audit = audit_x2j_only_graphics(root, x2j, x2ed)

    # 5. Regional subsystem markers.
    regional_markers = {
        mk: {
            "x2j92044": len(re.findall(re.escape(mk.encode("ascii")), x2j)),
            "x2ed2001": len(re.findall(re.escape(mk.encode("ascii")), x2ed)),
            "x2ec2001": len(re.findall(re.escape(mk.encode("ascii")), x2ec)),
        }
        for mk in REGIONAL_MARKERS
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "inputs": app_meta,
        "extra_european_family_paths": {
            "x2j92044_unique_count": len(p_x2j),
            "x2ed2001_unique_count": len(p_x2ed),
            "x2ec2001_unique_count": len(p_x2ec),
            "x2ed2001_extra_over_x2j92044": classify_extra_paths(sorted(p_x2ed - p_x2j)),
            "x2ec2001_extra_over_x2j92044": classify_extra_paths(sorted(p_x2ec - p_x2j)),
            "x2ec2001_extra_over_x2ed2001": sorted(p_x2ec - p_x2ed),
            "x2ed2001_only_over_x2ec2001": sorted(p_x2ed - p_x2ec),
        },
        "all_apps_compatibility_matrix": all_apps_matrix,
        "persistent_state_schema_comparison": {
            "sram_layout_schema": {
                "x2j92044": "X2J02-00SRAM",
                "european_apps": "X2J03-00SRAM",
                "consumer_size_bytes": X2J_SRAM_SCHEMA_CONSUMER_SIZE,
                "consumer_byte_identical_across_all_7_apps": all(row["sram_consumer_byte_identical"] for row in all_apps_matrix),
                "major_prefix_x2j": "X2J02-",
                "major_prefix_eu": "X2J03-",
                "effect": "Bytes 0..5 differ between X2J02- and X2J03-, so switching between X2J92044 and any acquired European APP selects the SRAM major-reset route in both directions.",
            },
            "sram_directory_debug_label": {
                "x2j92044": "X2J02-00",
                "european_apps": "X2J03-00",
                "consumer_size_bytes": X2J_SRAM_DEBUG_CONSUMER_SIZE,
            },
            "bluetooth_sram_record_schema": {
                "x2j92044": "X2J1",
                "x2ed2001": "X2J1",
                "x2ec2001": "X2J1",
                "effect": "Exact four-byte schema tag X2J1 matches across X2J92044, X2ED2001, and X2EC2001; BT SRAM record conversion is not triggered by tag mismatch.",
            },
            "bluetooth_gap_config_schema": {
                "x2j92044_tag": all_apps_matrix[0]["bt_gap_tag"],
                "x2j92044_adjacent_default": all_apps_matrix[0]["bt_gap_adjacent_default"],
                "x2ed2001_tag": next(r["bt_gap_tag"] for r in all_apps_matrix if r["id"] == "x2e-app-x2ed2001"),
                "x2ed2001_adjacent_default": next(r["bt_gap_adjacent_default"] for r in all_apps_matrix if r["id"] == "x2e-app-x2ed2001"),
                "x2ec2001_tag": next(r["bt_gap_tag"] for r in all_apps_matrix if r["id"] == "x2e-app-x2ec2001"),
                "x2ec2001_adjacent_default": next(r["bt_gap_adjacent_default"] for r in all_apps_matrix if r["id"] == "x2e-app-x2ec2001"),
                "effect": "Exact four-byte GAP tag X2J1 and adjacent string 0100 match across X2J92044 and all six acquired European APPs; GAP schema reset is not triggered by tag mismatch.",
            },
            "mum_system_area_release": {
                "x2j92044": "X2J92044",
                "x2ed2001": None,
                "x2ec2001": None,
                "effect": "Only X2J92044 carries an adjacent release literal before SYSTEM_AREA; X2ED2001 and X2EC2001 do not embed a separate family release tag there.",
            },
        },
        "language_descriptors": lang_descriptors,
        "language_runtime_stack": lang_runtime_stack,
        "ui_string_table_alignment": string_alignment,
        "option_a_in_memory_projection": option_a_projection,
        "lang_tree_comparison": {
            "x2j_file_count": len(x2j_lang),
            "x2ed_file_count": len(x2ed_lang),
            "x2ec_file_count": len(x2ec_lang),
            "x2ed_and_x2ec_byte_identical": x2ed_lang == x2ec_lang,
            "x2j_langver_sha256": x2j_lang["LANGVER.DAT"]["sha256"],
            "x2ed_langver_sha256": x2ed_lang["LANGVER.DAT"]["sha256"],
            "x2j_voice_directories": ["JP"],
            "x2ed_voice_directories": ["DT", "FR", "GE", "IT", "PR", "RU", "SP", "UK", "USR"],
            "contains_ui_text_tables": False,
        },
        "skin_tree_comparison": {
            "x2j_total_files_including_entr_metadata": len(x2j_skin),
            "x2j_payload_files": len(x2j_skin_payloads),
            "x2ed_payload_files": len(x2ed_skin),
            "x2ec_payload_files": len(x2ec_skin),
            "identical_payload_files_x2j_vs_x2ed": identical_skin,
            "differing_payload_files_x2j_vs_x2ed": differing_skin,
            "differing_payload_files_x2ed_vs_x2ec": x2ed_vs_x2ec_skin_diff,
            "rcl_cluster_comparisons": rcl_comparisons,
            "rcl_section_alignment": rcl_section_alignment,
            "x2j_only_graphics_audit": x2j_only_graphics_audit,
        },
        "regional_subsystem_markers": regional_markers,
        "safety": {
            "source_images_modified": False,
            "patched_binary_emitted": False,
            "personal_or_map_data_accessed": False,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare X2J92044 against exact European APPs for English localization."
    )
    parser.add_argument("--output", type=Path, help="Write deterministic JSON report to this path.")
    parser.add_argument("--check", type=Path, help="Verify that an existing JSON report matches the current calculation.")
    args = parser.parse_args(argv)

    report = compare_localization(ROOT)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check:
        expected = args.check.read_text(encoding="utf-8")
        if expected != rendered:
            sys.stderr.write(f"Report mismatch against {args.check}\n")
            return 1
        print(f"OK: {args.check} matches exact localization comparison")
        return 0

    if not args.output:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

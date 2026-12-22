"""Constants, RCL slot catalog, and metadata extractors for localization comparison."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import struct
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = 3
BASE_ADDRESS = 0x08002000
STRING_TABLE_SLOTS = 25236
STRING_TABLE_STRIDE = STRING_TABLE_SLOTS * 4

OWNED_ID = "x2j-app-x2j92044"
EUROPEAN_APP_IDS = (
    "x1e-app-x1eh2001",
    "x2e-app-x2ed2001",
    "x3e-app-x3e82004",
    "x1e-app-x1eg2001",
    "x2e-app-x2ec2001",
    "x3e-app-x3e52005",
)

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

X2J_LANG_SELECT_VA = 0x08AEA774
X2J_LANG_GET_ENC_VA = 0x08AEAD84
X2J_LANG_GET_STR_VA = 0x08AEAF0C
X2J_ENC_TO_CODEC_VA = 0x08AE8B5C
X2J_CODEC_TABLE_VA = 0x0966ED3C
X2J_AUX_OVERRIDE_VA = 0x098D9230
X2J_EUC_JP_DECODER_VA = 0x083BA74C
X2J_LATIN1_DECODER_VA = 0x083BA854
X2J_UTF8_DECODER_VA = 0x083BAD40

OPTION_A_NON_ASCII_EUC_JP_MAP: dict[int, bytes] = {
    198: b"\xa1\xeb",
    204: b"\xa1\xee",
    205: b"\xa1\xebF",
    6802: b"\xa1\xeb",
    8426: b"\xa1\xeb",
    9975: b"\xa1\xeb",
    12694: b"Francais",
    13072: b"Push DISP to change\rmodes.",
    15889: b"\xa1\xa6",
    16002: b"\xa1\xac",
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

X2J_ONLY_JP_TEXT_RCL_SLOTS: tuple[tuple[int, int, str, str, str], ...] = (
    (
        10,
        3,
        "stop_sign_tomare",
        "japan_navigation_etc_poi",
        "Japanese inverted-triangle stop sign (tomare)",
    ),
    (
        46,
        14,
        "status_kengai_out_of_service",
        "non_navigation_ui",
        "Cellular out-of-service status badge (kengai)",
    ),
    (
        46,
        15,
        "status_kennai_in_service",
        "non_navigation_ui",
        "Cellular in-service status badge (kennai)",
    ),
    (
        52,
        27,
        "poi_shokujidokoro_restaurant",
        "japan_navigation_etc_poi",
        "Restaurant POI icon with JP caption",
    ),
    (
        52,
        31,
        "poi_rurubu_logo",
        "japan_navigation_etc_poi",
        "Rurubu JP guidebook POI logo",
    ),
    (
        52,
        58,
        "parking_heisa_closed",
        "japan_navigation_etc_poi",
        "Parking closed badge (heisa, day/night)",
    ),
    (
        52,
        59,
        "parking_kusha_vacant",
        "japan_navigation_etc_poi",
        "Parking vacant badge (kusha, day/night)",
    ),
    (
        52,
        60,
        "parking_konzatsu_crowded",
        "japan_navigation_etc_poi",
        "Parking crowded badge (konzatsu, day/night)",
    ),
    (
        52,
        61,
        "parking_mansha_full",
        "japan_navigation_etc_poi",
        "Parking full badge (mansha, day/night)",
    ),
    (
        52,
        87,
        "poi_hoka_other",
        "japan_navigation_etc_poi",
        "Facility 'other' POI badge (hoka)",
    ),
    (
        52,
        91,
        "poi_card_katakana",
        "japan_navigation_etc_poi",
        "Payment card POI badge (katakana)",
    ),
    (
        58,
        96,
        "toll_etc_ippan_mixed",
        "japan_navigation_etc_poi",
        "Mixed ETC/cash toll lane badge",
    ),
    (
        58,
        97,
        "toll_ippan_cash",
        "japan_navigation_etc_poi",
        "Cash toll lane badge (ippan)",
    ),
    (
        58,
        102,
        "header_joho_carwings",
        "non_navigation_ui",
        "INFO / CarWings header emblem (joho)",
    ),
    (
        62,
        107,
        "map_preview_jp_1",
        "japan_navigation_etc_poi",
        "Japanese street map preview 1 (day/night)",
    ),
    (
        62,
        108,
        "map_preview_jp_2",
        "japan_navigation_etc_poi",
        "Japanese street map preview 2 (day/night)",
    ),
    (
        62,
        110,
        "map_preview_jp_3",
        "japan_navigation_etc_poi",
        "Japanese street map preview 3 (day/night)",
    ),
    (
        62,
        111,
        "map_preview_jp_4",
        "japan_navigation_etc_poi",
        "Japanese street map preview 4 (day/night)",
    ),
    (
        67,
        21,
        "badge_jufuku_duplicate",
        "non_navigation_ui",
        "Phonebook duplicate entry badge (jufuku)",
    ),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_u32(blob: bytes, va: int, base: int = BASE_ADDRESS) -> int:
    return struct.unpack_from("<I", blob, va - base)[0]


def read_cstr(
    blob: bytes,
    va: int,
    encoding: str = "utf-8",
    max_len: int = 512,
    base: int = BASE_ADDRESS,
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
        rf"(?:/dev1/|/ZZPROG/|/){re.escape(family)}(?:/[A-Za-z0-9_.%/-]*)?\x00".encode(
            "ascii"
        )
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
        _s0, d0, c0, _s1, d1, c1, _s2, d2, c2, _s3, d3, c3 = struct.unpack_from(
            "<12I", blob, off
        )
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
                if (
                    sz == 0
                    or sz > 0x400
                    or (ac - ad) != stride
                    or ad < d0
                    or (ad - d0) > 0x1000
                ):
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


def extract_root_getters(
    blob: bytes, vt_va: int, base: int = BASE_ADDRESS
) -> list[dict[str, Any]]:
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
        m_lid, m_flag, m_name_ptr = struct.unpack_from(
            "<III", blob, meta_va - base + i * 12
        )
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


def inventory_tree(root: Path) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            raw = p.read_bytes()
            result[rel] = {"size_bytes": len(raw), "sha256": sha256_bytes(raw)}
    return result

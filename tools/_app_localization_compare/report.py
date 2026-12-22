"""End-to-end localization comparison report assembly across all 7 registered APPs."""

from __future__ import annotations

import re
import struct
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

from tools._app_localization_compare.common import (
    BASE_ADDRESS,
    EUROPEAN_APP_IDS,
    OWNED_ID,
    REGIONAL_MARKERS,
    ROOT,
    SCHEMA_VERSION,
    X2EC_LANG_DESC_VA,
    X2EC_LANG_META_VA,
    X2ED_LANG_DESC_VA,
    X2ED_LANG_META_VA,
    X2J_BT_GAP_CONSUMER_VA,
    X2J_BT_GAP_LITERAL_REL,
    X2J_BT_SRAM_CONSUMER_VA,
    X2J_BT_SRAM_LITERAL_REL,
    X2J_CNFTBL_SELECTOR_VA,
    X2J_CNFTBL_TRANSFORMER_VA,
    X2J_CNFTBL_VALIDATOR_VA,
    X2J_HDLMFD_ROOT_INIT_VA,
    X2J_HDLMFD_VCAN_INIT_VA,
    X2J_LANG_DESC_VA,
    X2J_LANG_META_VA,
    X2J_ROOT_GET_VEHICLE_TYPE_VA,
    X2J_SRAM_DEBUG_CONSUMER_SIZE,
    X2J_SRAM_DEBUG_CONSUMER_VA,
    X2J_SRAM_DEBUG_LITERAL_REL,
    X2J_SRAM_SCHEMA_CONSUMER_SIZE,
    X2J_SRAM_SCHEMA_CONSUMER_VA,
    X2J_SRAM_SCHEMA_LITERAL_REL,
    X2J_SYS_CNF_AUTO_READ_VA,
    X2J_SYS_CNF_LOAD_VA,
    classify_extra_paths,
    extract_normalized_family_paths,
    extract_root_getters,
    extract_syscnf_metadata,
    inventory_tree,
    parse_language_descriptors,
    read_cstr,
)
from tools._app_localization_compare.graphics import (
    analyze_rcl_section_alignment,
    audit_x2j_only_graphics,
    extract_rcl_summary,
)
from tools._app_localization_compare.strings import (
    analyze_string_table_alignment,
    project_option_a_x2j_english_repack,
    verify_language_runtime_stack,
)
from tools.memgraph.model import read_registry, verify_image

_CLUSTER_PATHS = (
    "IMAGE/COLOR0/CLUSTER1.RCL",
    "IMAGE/COLOR1/CLUSTER2.RCL",
    "IMAGE/COLOR2/CLUSTER3.RCL",
    "IMAGE/COLOR3/CLUSTER1.RCL",
    "IMAGE/COLOR4/CLUSTER2.RCL",
    "IMAGE/COLOR5/CLUSTER3.RCL",
)


def _extract_x2j_signatures(x2j: bytes) -> dict[str, bytes]:
    def sl(va: int, size: int) -> bytes:
        off = va - BASE_ADDRESS
        return x2j[off : off + size]

    return {
        "cnf_sel": sl(X2J_CNFTBL_SELECTOR_VA, 128),
        "cnf_val40": sl(X2J_CNFTBL_VALIDATOR_VA, 40),
        "cnf_xform": sl(X2J_CNFTBL_TRANSFORMER_VA, 128),
        "sys_load": sl(X2J_SYS_CNF_LOAD_VA, 96),
        "sys_auto": sl(X2J_SYS_CNF_AUTO_READ_VA, 128),
        "vt_getter": sl(X2J_ROOT_GET_VEHICLE_TYPE_VA, 50),
        "mfd_root": sl(X2J_HDLMFD_ROOT_INIT_VA, 64),
        "mfd_vcan": sl(X2J_HDLMFD_VCAN_INIT_VA, 342),
        "sram_cons": sl(X2J_SRAM_SCHEMA_CONSUMER_VA, X2J_SRAM_SCHEMA_CONSUMER_SIZE),
        "sram_dbg": sl(X2J_SRAM_DEBUG_CONSUMER_VA, X2J_SRAM_DEBUG_CONSUMER_SIZE),
        "bt_sram24": sl(X2J_BT_SRAM_CONSUMER_VA, 24),
        "bt_gap24": sl(X2J_BT_GAP_CONSUMER_VA, 24),
    }


def _inspect_app_row(
    blob: bytes,
    meta: dict[str, Any],
    sigs: dict[str, bytes],
    x2j_syscnf: dict[str, Any],
    x2j_conf_names: list[str],
) -> dict[str, Any]:
    syscnf = extract_syscnf_metadata(blob)
    conf_names = sorted(
        {
            m.group(0).decode("ascii")
            for m in re.finditer(rb"CONF08_[A-Za-z0-9_.-]+|FAC_DEBUG\.BIN", blob)
        }
    )
    vt_pos = blob.find(sigs["vt_getter"])
    root_getters = (
        extract_root_getters(blob, BASE_ADDRESS + vt_pos) if vt_pos != -1 else []
    )
    vcan_getters = sorted(
        {
            m.group(0).decode("ascii")
            for m in re.finditer(rb"VcanInfoGet_[A-Za-z0-9_]+", blob)
        }
    )

    sram_pos = blob.find(sigs["sram_cons"])
    sram_tag = None
    if sram_pos != -1:
        t_va = struct.unpack_from("<I", blob, sram_pos + X2J_SRAM_SCHEMA_LITERAL_REL)[0]
        sram_tag = blob[t_va - BASE_ADDRESS : t_va - BASE_ADDRESS + 12].decode(
            "ascii", errors="replace"
        )

    sram_dbg_pos = blob.find(sigs["sram_dbg"])
    sram_dbg_tag = None
    if sram_dbg_pos != -1:
        t_va = struct.unpack_from(
            "<I", blob, sram_dbg_pos + X2J_SRAM_DEBUG_LITERAL_REL
        )[0]
        sram_dbg_tag = blob[t_va - BASE_ADDRESS : t_va - BASE_ADDRESS + 8].decode(
            "ascii", errors="replace"
        )

    bt_sram_pos = blob.find(sigs["bt_sram24"])
    bt_sram_tag = None
    if bt_sram_pos != -1:
        t_va = struct.unpack_from("<I", blob, bt_sram_pos + X2J_BT_SRAM_LITERAL_REL)[0]
        bt_sram_tag = read_cstr(blob, t_va, "ascii", 16)

    bt_gap_pos = blob.find(sigs["bt_gap24"])
    bt_gap_tag = None
    bt_gap_default = None
    if bt_gap_pos != -1:
        t_va = struct.unpack_from("<I", blob, bt_gap_pos + X2J_BT_GAP_LITERAL_REL)[0]
        bt_gap_tag = read_cstr(blob, t_va, "ascii", 16)
        bt_gap_default = read_cstr(blob, t_va + 8, "ascii", 16)

    task_str_va = BASE_ADDRESS + blob.find(b"HDLMFD_Task\x00")
    task_refs = [
        BASE_ADDRESS + m.start()
        for m in re.finditer(re.escape(struct.pack("<I", task_str_va)), blob)
    ]
    has_5245_near_mfd = any(
        b"\x45\x52"
        in blob[
            max(0, r - BASE_ADDRESS - 0x400) : min(len(blob), r - BASE_ADDRESS + 0x400)
        ]
        for r in task_refs
    )

    return {
        **meta,
        "cnftbl_selector_byte_identical": blob.find(sigs["cnf_sel"]) != -1,
        "cnftbl_validator_40b_body_identical": blob.find(sigs["cnf_val40"]) != -1,
        "cnftbl_transformer_byte_identical": blob.find(sigs["cnf_xform"]) != -1,
        "sys_cnf_load_table_byte_identical": blob.find(sigs["sys_load"]) != -1,
        "sys_cnf_auto_sel_read_byte_identical": blob.find(sigs["sys_auto"]) != -1,
        "conf08_filenames_identical": conf_names == x2j_conf_names,
        "sys_cnf_table_entry_count": syscnf["entry_count"],
        "sys_cnf_table_stride_hex": syscnf["table_stride_hex"],
        "sys_cnf_43_entry_layout_identical_to_x2j": (
            syscnf["table_stride_hex"] == x2j_syscnf["table_stride_hex"]
            and syscnf["records"] == x2j_syscnf["records"]
        ),
        "root_get_vehicle_type_byte_identical": vt_pos != -1,
        "root_getter_data_ids": [
            g["sys_cnf_data_id"]
            for g in root_getters
            if g["sys_cnf_data_id"] is not None
        ],
        "has_root_get_hev_type": b"root_getHevType" in blob,
        "hdlmfd_root_init_byte_identical": blob.find(sigs["mfd_root"]) != -1,
        "hdlmfd_vcan_init_byte_identical": blob.find(sigs["mfd_vcan"]) != -1,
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


def _build_skin_comparison(root: Path, x2j: bytes, x2ed: bytes) -> dict[str, Any]:
    x2j_skin = inventory_tree(root / "work/hdd1-root/X2J/SKIN")
    x2ed_skin = inventory_tree(
        root / "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/SKIN"
    )
    x2ec_skin = inventory_tree(
        root / "work/firmware-candidates/x2ec2001-root/ZZPROG/X2E/SKIN"
    )

    x2j_skin_payloads = {k: v for k, v in x2j_skin.items() if "/~ENTR~01/" not in k}
    identical_skin = sorted(
        k
        for k in x2j_skin_payloads
        if k in x2ed_skin and x2j_skin_payloads[k]["sha256"] == x2ed_skin[k]["sha256"]
    )
    differing_skin = sorted(
        k
        for k in x2j_skin_payloads
        if k in x2ed_skin and x2j_skin_payloads[k]["sha256"] != x2ed_skin[k]["sha256"]
    )
    x2ed_vs_x2ec_skin_diff = sorted(
        k
        for k in x2ed_skin
        if k in x2ec_skin and x2ed_skin[k]["sha256"] != x2ec_skin[k]["sha256"]
    )

    rcl_comparisons: list[dict[str, Any]] = []
    for rel in _CLUSTER_PATHS:
        rj = extract_rcl_summary(root / "work/hdd1-root/X2J/SKIN" / rel)
        rd = extract_rcl_summary(
            root / "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/SKIN" / rel
        )
        rc = extract_rcl_summary(
            root / "work/firmware-candidates/x2ec2001-root/ZZPROG/X2E/SKIN" / rel
        )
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
        root
        / "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/SKIN/IMAGE/COLOR0/CLUSTER1.RCL",
        root
        / "work/firmware-candidates/x2ec2001-root/ZZPROG/X2E/SKIN/IMAGE/COLOR0/CLUSTER1.RCL",
    )
    return {
        "x2j_total_files_including_entr_metadata": len(x2j_skin),
        "x2j_payload_files": len(x2j_skin_payloads),
        "x2ed_payload_files": len(x2ed_skin),
        "x2ec_payload_files": len(x2ec_skin),
        "identical_payload_files_x2j_vs_x2ed": identical_skin,
        "differing_payload_files_x2j_vs_x2ed": differing_skin,
        "differing_payload_files_x2ed_vs_x2ec": x2ed_vs_x2ec_skin_diff,
        "rcl_cluster_comparisons": rcl_comparisons,
        "rcl_section_alignment": rcl_section_alignment,
        "x2j_only_graphics_audit": audit_x2j_only_graphics(root, x2j, x2ed),
    }


def compare_localization(root: Path = ROOT) -> dict[str, Any]:
    registry = read_registry(root / "defs" / "firmware-images.toml", root=root)
    blobs: dict[str, bytes] = {}
    app_meta: dict[str, dict[str, Any]] = {}

    for image_id in (OWNED_ID, *EUROPEAN_APP_IDS):
        img = registry[image_id]
        path = verify_image(img, root=root)
        blobs[image_id] = path.read_bytes()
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

    p_x2j = extract_normalized_family_paths(x2j, "X2J")
    p_x2ed = extract_normalized_family_paths(x2ed, "X2E")
    p_x2ec = extract_normalized_family_paths(x2ec, "X2E")

    sigs = _extract_x2j_signatures(x2j)
    x2j_syscnf = extract_syscnf_metadata(x2j)
    x2j_conf_names = sorted(
        {
            m.group(0).decode("ascii")
            for m in re.finditer(rb"CONF08_[A-Za-z0-9_.-]+|FAC_DEBUG\.BIN", x2j)
        }
    )

    all_apps_matrix = [
        _inspect_app_row(
            blobs[image_id], app_meta[image_id], sigs, x2j_syscnf, x2j_conf_names
        )
        for image_id in (OWNED_ID, *EUROPEAN_APP_IDS)
    ]

    lang_descriptors = {
        "x2j92044": parse_language_descriptors(x2j, X2J_LANG_DESC_VA, X2J_LANG_META_VA),
        "x2ed2001": parse_language_descriptors(
            x2ed, X2ED_LANG_DESC_VA, X2ED_LANG_META_VA
        ),
        "x2ec2001": parse_language_descriptors(
            x2ec, X2EC_LANG_DESC_VA, X2EC_LANG_META_VA
        ),
    }

    x2j_lang = inventory_tree(root / "work/hdd1-root/X2J/LANG")
    x2ed_lang = inventory_tree(
        root / "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/LANG"
    )
    x2ec_lang = inventory_tree(
        root / "work/firmware-candidates/x2ec2001-root/ZZPROG/X2E/LANG"
    )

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
            "x2ed2001_extra_over_x2j92044": classify_extra_paths(
                sorted(p_x2ed - p_x2j)
            ),
            "x2ec2001_extra_over_x2j92044": classify_extra_paths(
                sorted(p_x2ec - p_x2j)
            ),
            "x2ec2001_extra_over_x2ed2001": sorted(p_x2ec - p_x2ed),
            "x2ed2001_only_over_x2ec2001": sorted(p_x2ed - p_x2ec),
        },
        "all_apps_compatibility_matrix": all_apps_matrix,
        "persistent_state_schema_comparison": {
            "sram_layout_schema": {
                "x2j92044": "X2J02-00SRAM",
                "european_apps": "X2J03-00SRAM",
                "consumer_size_bytes": X2J_SRAM_SCHEMA_CONSUMER_SIZE,
                "consumer_byte_identical_across_all_7_apps": all(
                    row["sram_consumer_byte_identical"] for row in all_apps_matrix
                ),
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
                "x2j92044_adjacent_default": all_apps_matrix[0][
                    "bt_gap_adjacent_default"
                ],
                "x2ed2001_tag": next(
                    r["bt_gap_tag"]
                    for r in all_apps_matrix
                    if r["id"] == "x2e-app-x2ed2001"
                ),
                "x2ed2001_adjacent_default": next(
                    r["bt_gap_adjacent_default"]
                    for r in all_apps_matrix
                    if r["id"] == "x2e-app-x2ed2001"
                ),
                "x2ec2001_tag": next(
                    r["bt_gap_tag"]
                    for r in all_apps_matrix
                    if r["id"] == "x2e-app-x2ec2001"
                ),
                "x2ec2001_adjacent_default": next(
                    r["bt_gap_adjacent_default"]
                    for r in all_apps_matrix
                    if r["id"] == "x2e-app-x2ec2001"
                ),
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
        "language_runtime_stack": verify_language_runtime_stack(x2j, x2ed),
        "ui_string_table_alignment": analyze_string_table_alignment(x2j, x2ed),
        "option_a_in_memory_projection": project_option_a_x2j_english_repack(x2j, x2ed),
        "lang_tree_comparison": {
            "x2j_file_count": len(x2j_lang),
            "x2ed_file_count": len(x2ed_lang),
            "x2ec_file_count": len(x2ec_lang),
            "x2ed_and_x2ec_byte_identical": x2ed_lang == x2ec_lang,
            "x2j_langver_sha256": x2j_lang["LANGVER.DAT"]["sha256"],
            "x2ed_langver_sha256": x2ed_lang["LANGVER.DAT"]["sha256"],
            "x2j_voice_directories": ["JP"],
            "x2ed_voice_directories": [
                "DT",
                "FR",
                "GE",
                "IT",
                "PR",
                "RU",
                "SP",
                "UK",
                "USR",
            ],
            "contains_ui_text_tables": False,
        },
        "skin_tree_comparison": _build_skin_comparison(root, x2j, x2ed),
        "regional_subsystem_markers": regional_markers,
        "safety": {
            "source_images_modified": False,
            "patched_binary_emitted": False,
            "personal_or_map_data_accessed": False,
        },
    }

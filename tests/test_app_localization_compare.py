from __future__ import annotations

import json
from pathlib import Path
import struct
import tempfile
import unittest

from tools.app_localization_compare import (
    analyze_string_table_alignment,
    classify_extra_paths,
    extract_normalized_family_paths,
    extract_rcl_summary,
    extract_syscnf_metadata,
    project_option_a_x2j_english_repack,
)

ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = ROOT / "refs" / "app-localization-comparison.json"


class AppLocalizationCompareTests(unittest.TestCase):
    maxDiff = None

    def test_classify_extra_paths_separates_lang_tgm_and_other(self) -> None:
        result = classify_extra_paths(
            [
                "/<FAMILY>/LANG",
                "/<FAMILY>/LANG/VOICE/UK/GUIDE",
                "/<FAMILY>/LANG/VOICE/USR/RUK00261.TGM",
                "/<FAMILY>/CUSTOM/OTHER",
            ]
        )
        self.assertEqual(result["total_count"], 4)
        self.assertFalse(result["all_under_lang_tree"])
        self.assertEqual(result["lang_and_voice_directory_count"], 2)
        self.assertEqual(result["vr_tgm_grammar_count"], 1)
        self.assertEqual(result["non_lang_path_count"], 1)

    def test_extract_normalized_family_paths(self) -> None:
        blob = b"\x00/dev1/X2E/CNFTBL\x00/ZZPROG/X2E/APP\x00/X2E/LANG/VOICE/UK/VR\x00"
        paths = extract_normalized_family_paths(blob, "X2E")
        self.assertEqual(
            paths,
            {
                "/dev1/<FAMILY>/CNFTBL",
                "/ZZPROG/<FAMILY>/APP",
                "/<FAMILY>/LANG/VOICE/UK/VR",
            },
        )

    def test_extract_syscnf_metadata_from_synthetic_blob(self) -> None:
        base = 0x08002000
        d0 = 0x0A680188
        c0 = d0 + 0x7DC
        entries = [
            (1, d0 + 0, c0 + 0),
            (2, d0 + 2, c0 + 2),
            (1, d0 + 4, c0 + 4),
            (1, d0 + 5, c0 + 5),
            (4, d0 + 8, c0 + 8),
        ]
        blob = (
            b"\x00" * 16
            + b"".join(struct.pack("<III", *e) for e in entries)
            + b"\x00" * 24
        )
        meta = extract_syscnf_metadata(blob, base=base)
        self.assertEqual(meta["table_va"], f"0x{base + 16:08x}")
        self.assertEqual(meta["table_stride_hex"], "0x7dc")
        self.assertEqual(meta["entry_count"], 5)
        self.assertEqual(meta["records"][1]["size_bytes"], 2)
        self.assertEqual(meta["records"][1]["default_offset"], 2)

    def test_synthetic_string_table_alignment_and_pool_budget(self) -> None:
        base = 0x08002000
        slots = 7
        # Build synthetic X2J image matching the real insertion geometry:
        # slot 0=A00 ("設定"), slot 1=A01 ("油温"), slot 2=None (empty, matches X2J[7848]),
        # slot 3=A03 ("ブースト"), slot 4=None ("ソナー"), slot 5=A05 ("日本専用").
        j_buf = bytearray(0x280)
        j_strs = {
            0: ("システム設定メニュー".encode("euc_jp"), b"A00"),
            1: ("エンジンオイル温度計".encode("euc_jp"), b"A01"),
            3: ("ターボブースト圧力".encode("euc_jp"), b"A03"),
            4: ("パーキングソナーセンサー".encode("euc_jp"), None),
            5: ("日本専用".encode("euc_jp"), b"A05"),
        }
        cur = 0x20
        jp_ptrs = [0] * slots
        idx_ptrs = [0] * slots
        for sl, (jp_b, _idx_b) in j_strs.items():
            j_buf[cur : cur + len(jp_b) + 1] = jp_b + b"\x00"
            jp_ptrs[sl] = base + cur
            cur = (cur + len(jp_b) + 1 + 3) & ~3
        for sl, (_, idx_b) in j_strs.items():
            if idx_b is not None:
                j_buf[cur : cur + len(idx_b) + 1] = idx_b + b"\x00"
                idx_ptrs[sl] = base + cur
                cur = (cur + len(idx_b) + 1 + 3) & ~3
        for sl in range(slots):
            struct.pack_into("<I", j_buf, 0x180 + sl * 4, jp_ptrs[sl])
            struct.pack_into("<I", j_buf, 0x1C0 + sl * 4, idx_ptrs[sl])

        # Build synthetic X2ED image with 1 insertion at slot 2 ("Rearwide Camera"):
        # slot 0=A00 ("Settings"), slot 1=A01 ("Oil Temp"), slot 2=None ("Rearwide Camera"),
        # slot 3=None (None), slot 4=A03 ("Boost"), slot 5=None ("Parking Sensors"), slot 6=A05 (None).
        e_buf = bytearray(0x280)
        e_strs = {
            0: (b"Settings", b"A00"),
            1: (b"Oil Temp", b"A01"),
            2: (b"Rearwide Camera", None),
            4: (b"Boost", b"A03"),
            5: (b"Parking Sensors", None),
            6: (None, b"A05"),
        }
        cur = 0x20
        en_ptrs = [0] * slots
        e_idx_ptrs = [0] * slots
        for sl, (en_b, _idx_b) in e_strs.items():
            if en_b is not None:
                e_buf[cur : cur + len(en_b) + 1] = en_b + b"\x00"
                en_ptrs[sl] = base + cur
                cur = (cur + len(en_b) + 1 + 3) & ~3
        for sl, (_, idx_b) in e_strs.items():
            if idx_b is not None:
                e_buf[cur : cur + len(idx_b) + 1] = idx_b + b"\x00"
                e_idx_ptrs[sl] = base + cur
                cur = (cur + len(idx_b) + 1 + 3) & ~3
        for sl in range(slots):
            struct.pack_into("<I", e_buf, 0x180 + sl * 4, en_ptrs[sl])
            struct.pack_into("<I", e_buf, 0x1C0 + sl * 4, e_idx_ptrs[sl])

        res = analyze_string_table_alignment(
            bytes(j_buf),
            bytes(e_buf),
            j_jp_va=base + 0x180,
            j_idx_va=base + 0x1C0,
            ed_en_va=base + 0x180,
            ed_idx_va=base + 0x1C0,
            slots=slots,
            base=base,
        )
        self.assertEqual(res["breakpoint_last_shift_0_slot"], 1)
        self.assertEqual(res["breakpoint_first_shift_plus1_slot"], 3)
        self.assertEqual(res["inserted_x2ed_text"], "Rearwide Camera")
        self.assertEqual(res["x2j_non_null_slots"], 5)
        self.assertEqual(res["x2j_slots_with_x2ed_english_by_index_code"], 3)
        self.assertEqual(res["x2j_slots_with_x2ed_english_null_index_aligned"], 1)
        self.assertEqual(res["x2j_slots_with_x2ed_english"], 4)
        self.assertEqual(res["x2j_jp_pool"]["sh4_mov_l_pool_loads_outside_table"], 0)

        # Verify non-emitting Option A repack on the same synthetic pair (with 4-byte checksum slot).
        proj = project_option_a_x2j_english_repack(
            bytes(j_buf),
            bytes(e_buf),
            j_jp_va=base + 0x180,
            j_idx_va=base + 0x1C0,
            ed_en_va=base + 0x180,
            ed_idx_va=base + 0x1C0,
            slots=slots,
            non_ascii_map={},
            base=base,
        )
        self.assertTrue(proj["checksum_valid"])
        self.assertFalse(proj["emitted_to_disk"])
        self.assertEqual(proj["translated_english_slots"], 4)
        self.assertEqual(proj["kept_jp_only_slots"], 1)
        self.assertTrue(proj["zero_bytes_changed_outside_pool_table_checksum"])

    def test_extract_rcl_summary_synthetic(self) -> None:
        png = b"\x89PNG\r\n\x1a\n" + b"body" + b"IEND\xaeB`\x82"
        buf = bytearray(0x200)
        buf[0:6] = b"Xanavi"
        buf[32:52] = b"20121207-204243 08IT"
        buf[80:88] = b"INFINITI"
        struct.pack_into(">I", buf, 0x100, 0x114)
        first_png = 0x160
        struct.pack_into(">4I", buf, 0x120, first_png, first_png, len(png), len(png))
        buf[first_png : first_png + len(png)] = png
        with tempfile.TemporaryDirectory() as tmp:
            rcl_path = Path(tmp) / "CLUSTER1.RCL"
            rcl_path.write_bytes(bytes(buf))
            summary = extract_rcl_summary(rcl_path)
        self.assertEqual(summary["brand"], "INFINITI")
        self.assertEqual(summary["index_table_start"], "0x120")
        self.assertEqual(summary["group0_record_count"], 1)
        self.assertEqual(summary["unique_png_count"], 1)

    def _assert_compatibility_and_alignment(self, report: dict[str, object]) -> None:
        extra = report["extra_european_family_paths"]
        assert isinstance(extra, dict)
        self.assertEqual(extra["x2ed2001_extra_over_x2j92044"]["total_count"], 35)
        self.assertTrue(extra["x2ed2001_extra_over_x2j92044"]["all_under_lang_tree"])
        self.assertEqual(extra["x2ec2001_extra_over_x2j92044"]["total_count"], 42)
        self.assertTrue(extra["x2ec2001_extra_over_x2j92044"]["all_under_lang_tree"])
        self.assertEqual(
            extra["x2ec2001_extra_over_x2j92044"]["vr_tgm_grammar_count"], 7
        )

        # All 7 APPs share identical CNFTBL code, CONF08 filenames, and 43-entry SYS_CNF layout.
        matrix = report["all_apps_compatibility_matrix"]
        assert isinstance(matrix, list)
        for row in matrix:
            self.assertTrue(row["cnftbl_selector_byte_identical"])
            self.assertTrue(row["cnftbl_validator_40b_body_identical"])
            self.assertTrue(row["cnftbl_transformer_byte_identical"])
            self.assertTrue(row["sys_cnf_load_table_byte_identical"])
            self.assertTrue(row["sys_cnf_auto_sel_read_byte_identical"])
            self.assertTrue(row["conf08_filenames_identical"])
            self.assertTrue(row["sys_cnf_43_entry_layout_identical_to_x2j"])
            self.assertTrue(row["root_get_vehicle_type_byte_identical"])
            self.assertTrue(row["hdlmfd_root_init_byte_identical"])
            self.assertTrue(row["has_0x5245_near_hdlmfd_task"])
            self.assertTrue(row["sram_consumer_byte_identical"])
            self.assertEqual(row["bt_sram_tag"], "X2J1")
            self.assertEqual(row["bt_gap_tag"], "X2J1")
            self.assertEqual(row["bt_gap_adjacent_default"], "0100")

        # SRAM schema differs on major prefix (X2J02- vs X2J03-).
        schema_cmp = report["persistent_state_schema_comparison"]
        assert isinstance(schema_cmp, dict)
        sram = schema_cmp["sram_layout_schema"]
        self.assertEqual(sram["x2j92044"], "X2J02-00SRAM")
        self.assertEqual(sram["european_apps"], "X2J03-00SRAM")

        # UI string table alignment & zero mov.l pool loads proof.
        align = report["ui_string_table_alignment"]
        assert isinstance(align, dict)
        self.assertEqual(align["slot_count_per_language"], 25236)
        self.assertEqual(align["x2j_non_null_slots"], 8815)
        self.assertEqual(align["x2j_slots_with_x2ed_english"], 5630)
        self.assertEqual(align["non_ascii_english_count"], 13)
        self.assertTrue(align["x2j_jp_pool"]["fits_without_relocation"])
        self.assertGreater(align["x2j_jp_pool"]["headroom_bytes"], 6000)
        self.assertEqual(align["x2j_jp_pool"]["sh4_mov_l_pool_loads_outside_table"], 0)
        self.assertEqual(align["mfd_window_8080_8164"]["x2j_non_null_slots"], 43)
        self.assertEqual(
            align["mfd_window_8080_8164"]["matched_x2ed_english_slots"], 36
        )

    def _assert_skin_contracts(self, report: dict[str, object]) -> None:
        lang = report["lang_tree_comparison"]
        skin = report["skin_tree_comparison"]
        assert isinstance(lang, dict)
        assert isinstance(skin, dict)
        self.assertFalse(lang["contains_ui_text_tables"])
        self.assertTrue(lang["x2ed_and_x2ec_byte_identical"])
        rcl0 = skin["rcl_cluster_comparisons"][0]
        self.assertEqual(rcl0["x2j"]["index_table_start"], "0x57c")
        self.assertEqual(rcl0["x2ed"]["index_table_start"], "0x5bc")
        self.assertEqual(rcl0["only_x2ec_over_x2ed_unique_png"], 58)

        sec = skin["rcl_section_alignment"]
        self.assertEqual(sec["x2j_section_count"], 69)
        self.assertEqual(sec["x2ed_section_count"], 73)
        self.assertEqual(sec["x2j_100_percent_identical_section_count"], 40)
        self.assertEqual(sec["x2j_only_section_count"], 5)
        self.assertEqual(sec["x2ed_only_section_count"], 8)
        self.assertTrue(sec["all_x2j_800x480_backgrounds_shared_with_x2ed"])
        self.assertEqual(sec["x2ec_extra_sections_over_x2ed"][0]["x2ec_section"], 55)
        self.assertEqual(sec["x2ec_extra_sections_over_x2ed"][0]["added_png"], 58)

        # Complete visual + hash-bound audit of all 447 X2J-only RCL PNGs and 44 APP.BIN PNGs.
        gfx = skin["x2j_only_graphics_audit"]
        self.assertEqual(gfx["x2j_only_unique_png"], 447)
        self.assertEqual(gfx["x2j_only_bearing_section_count"], 21)
        self.assertEqual(gfx["x2j_sections_with_zero_x2j_only_png"], 48)
        self.assertTrue(gfx["all_six_color_clusters_share_exact_21_sections"])
        self.assertEqual(gfx["mfd_x2j_only_jp_text_png_count"], 0)
        self.assertEqual(gfx["jp_text_slot_count"], 19)
        self.assertEqual(gfx["jp_text_unique_png_count"], 27)
        self.assertEqual(gfx["non_navigation_ui_jp_text_png_count"], 4)
        self.assertEqual(gfx["japan_navigation_etc_poi_jp_text_png_count"], 23)
        self.assertEqual(gfx["text_free_x2j_only_png_count"], 420)
        self.assertEqual(gfx["app_bin_embedded_pngs"]["x2j_jp_text_png_count"], 0)
        self.assertEqual(gfx["splash_i_rcl_type0_diff"]["x2j_only_unique_frames"], 3)
        self.assertFalse(gfx["option_a_skin_modification_required"])

    def _assert_runtime_and_option_a_contracts(self, report: dict[str, object]) -> None:
        # Runtime language codec stack & non-emitting Option A projection.
        stack = report["language_runtime_stack"]
        assert isinstance(stack, dict)
        self.assertEqual(stack["codec_table_entry_count"], 24)
        self.assertEqual(
            stack["compiled_decoders_in_x2j"]["euc_jp_0x80ff0002"], "0x083ba74c"
        )
        self.assertEqual(
            stack["compiled_decoders_in_x2j"]["latin1_0x80ff0003"], "0x083ba854"
        )
        self.assertEqual(
            stack["compiled_decoders_in_x2j"]["utf8_0x00040010"], "0x083bad40"
        )
        self.assertEqual(len(stack["x2j_latin1_overrides"]), 4)

        opt_a = report["option_a_in_memory_projection"]
        safety = report["safety"]
        assert isinstance(opt_a, dict)
        assert isinstance(safety, dict)
        self.assertFalse(opt_a["emitted_to_disk"])
        self.assertTrue(opt_a["checksum_valid"])
        self.assertTrue(opt_a["zero_bytes_changed_outside_pool_table_checksum"])
        self.assertEqual(opt_a["translated_english_slots"], 5630)
        self.assertEqual(opt_a["non_ascii_mapped_slots"], 13)
        self.assertEqual(opt_a["kept_jp_only_slots"], 3185)
        self.assertEqual(opt_a["total_active_slots_verified"], 8815)
        self.assertEqual(opt_a["pool_headroom_bytes"], 6882)
        self.assertEqual(
            opt_a["projected_sha256"],
            "d93bdd084735c873ff03aa48273d9e8a7387f196fb39810229e143ec7553d556",
        )
        self.assertFalse(safety["patched_binary_emitted"])

    def test_checked_localization_comparison_report_contract(self) -> None:
        report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
        self.assertEqual(report["schema_version"], 3)
        self.assertEqual(len(report["inputs"]), 7)
        self.assertEqual(len(report["all_apps_compatibility_matrix"]), 7)
        self._assert_compatibility_and_alignment(report)
        self._assert_skin_contracts(report)
        self._assert_runtime_and_option_a_contracts(report)


if __name__ == "__main__":
    unittest.main()

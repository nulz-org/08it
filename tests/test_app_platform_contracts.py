"""Tests for MGR_CAN occupancy, SYS_CNF PROM persistence, and VehicleType tails."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from tools.app_platform_contracts import DEFAULT_OUTPUT, build_report

ROOT = Path(__file__).resolve().parent.parent


class AppPlatformContractsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tracked = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
        try:
            cls.generated = build_report()
        except FileNotFoundError:
            cls.generated = None

    def test_tracked_evidence_matches_deterministic_generator(self) -> None:
        if self.generated is None:
            self.skipTest("local firmware images not present in work/")
        self.assertEqual(self.tracked, self.generated)

    def test_mgr_can_has_no_unregister_and_full_literal_coverage(self) -> None:
        mgr = self.tracked["mgr_can_occupancy"]
        self.assertFalse(mgr["unregister_path_exists"])
        self.assertEqual(mgr["handle_capacity"], 63)
        self.assertEqual(mgr["scpu_rx_group_capacity"], 64)
        self.assertEqual(len(mgr["handle_counter_all_le32_refs"]), 3)
        self.assertEqual(mgr["regist_api_total_le32_refs"], 22)
        self.assertEqual(mgr["regist_diag_api_total_le32_refs"], 2)

        budget = mgr["budget_summary"]
        self.assertEqual(budget["static_worst_case_handles_all_options"], 54)
        self.assertEqual(budget["static_worst_case_free_handles"], 9)
        self.assertEqual(
            budget["v36_with_0x5245_non_hev_no_avm_no_roof_handles_upper_bound"], 42
        )
        self.assertEqual(budget["v36_with_0x5245_free_handles_lower_bound"], 21)
        self.assertGreaterEqual(budget["v36_with_0x5245_free_handles_lower_bound"], 17)
        self.assertEqual(budget["unique_vcan_rx_ids_all_options_count"], 25)
        self.assertEqual(budget["unique_vcan_rx_ids_v36_gtr_count"], 18)

    def test_osm_prom_9_blocks_and_sys_cnf_persistence_contract(self) -> None:
        prom = self.tracked["sys_cnf_and_prom_persistence"]
        self.assertTrue(prom["prom_table_app_bot_byte_identical"])
        self.assertEqual(prom["mirror_table_words"], [0, 1, 0, 0])
        blocks = {b["block_id"]: b for b in prom["blocks"]}
        self.assertEqual(len(blocks), 9)
        self.assertEqual(blocks[0]["nor_flash_va"], "0xa0380000")
        self.assertEqual(blocks[0]["mirrored_by"], 1)
        self.assertEqual(blocks[1]["nor_flash_va"], "0xa03a0000")
        self.assertEqual(blocks[1]["is_mirror_of"], 0)
        self.assertEqual(blocks[2]["nor_flash_va"], "0xa03f4000")
        self.assertEqual(blocks[2]["owner"], "SYS_CNF DefaultTable")
        self.assertEqual(blocks[3]["nor_flash_va"], "0xa03f6000")
        self.assertEqual(blocks[3]["owner"], "SYS_CNF ConfigTable")
        self.assertEqual(blocks[8]["nor_flash_va"], "0xa03f2000")
        self.assertIn("DNK", blocks[8]["owner"])

        pers = prom["sys_cnf_write_persistence"]
        self.assertTrue(pers["is_persistent_across_power_cycle"])
        self.assertIn("0xa03f6000", pers["physical_target_config_table"])
        self.assertIn("sys_2_7", pers["console_commands"])
        self.assertIn("sys_2_9", pers["console_commands"])
        self.assertIn("sys_2_99", pers["console_commands"])

    def test_vehicle_type_formatter_ecoscore_and_speed_pulse_filter(self) -> None:
        vt = self.tracked["vehicle_type_tails"]
        fmt = vt["vehicle_type_formatter"]
        self.assertEqual(fmt["total_matched_values"], 26)
        labels = {e["vehicle_type"]: e["label"] for e in fmt["entries"]}
        self.assertEqual(labels["0x5245"], "D52E")
        self.assertEqual(labels["0x5341"], "L53A,D53A,E53A")
        self.assertEqual(labels["0x4244"], "P42D,E42D")
        self.assertEqual(labels["0x6141"], "X61A")
        self.assertEqual(labels["0x6142"], "X61B")

        sheet = vt["hidden_info_kind7_sheet"]
        self.assertEqual(sheet["resource_id"], "0x01a011d3")
        self.assertEqual(sheet["visible_title"]["string_id"], "0x21ba")
        self.assertEqual(sheet["visible_title"]["text_jp"], "エコスコア")
        self.assertEqual(sheet["history_sheet"]["resource_id"], "0x01a011d1")
        self.assertEqual(sheet["history_sheet"]["visible_title"]["string_id"], "0x21c3")
        self.assertEqual(
            sheet["history_sheet"]["visible_title"]["text_jp"], "エコスコア履歴"
        )
        self.assertIn("SHOWS", sheet["polarity"])

        pls = vt["iom_sns_filter_pls"]
        self.assertEqual(pls["filter_pls_va"], "0x0836171c")
        self.assertEqual(pls["timer_set_va"], "0x08361840")
        self.assertIn("speed pulse", pls["physical_signal"].lower())
        self.assertIn("1000 ms", pls["filter_logic"])


if __name__ == "__main__":
    unittest.main()

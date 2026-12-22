from __future__ import annotations

import json
from pathlib import Path
import unittest

from tools.app_sh4_core_bot_contracts import (
    APP_REGIONS,
    BOT_REGIONS,
    DEFAULT_APP_PATH,
    DEFAULT_BOT_PATH,
    DEFAULT_OUTPUT_PATH,
    EXPECTED_BOOT_TASK_COUNT,
    EXPECTED_INSTALLED_FAMILY_SELECTORS,
    EXPECTED_ZZATTRIB_REFS,
    PLD_PATH_SELECTOR_COUNT,
    RESERVED_HEAP_SIZE,
    STOCK_HEAP_SIZE,
    analyze_contracts,
)

ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = ROOT / DEFAULT_OUTPUT_PATH
APP_PATH = ROOT / DEFAULT_APP_PATH
BOT_PATH = ROOT / DEFAULT_BOT_PATH


class AppSh4CoreBotContractsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))

    def test_checked_in_report_matches_live_binary_verification(self) -> None:
        if not (APP_PATH.is_file() and BOT_PATH.is_file()):
            self.skipTest("local APP.BIN or BOT0001 working copy not present")
        live = analyze_contracts(APP_PATH, BOT_PATH)
        self.assertEqual(self.report, live)

    def test_sh4_cache_coherence_accepts_p0_and_p1_and_rejects_p2(self) -> None:
        cache = self.report["sh4_cache_coherence"]
        self.assertEqual(cache["cache_text_update"], "0x092e2e40")
        self.assertEqual(cache["cache_lib_vtable"], "0x0a1cd2dc")
        self.assertEqual(cache["ccr_write_nop_count"], 8)
        gate = cache["range_gate"]
        self.assertTrue(gate["stage1_fixed_ram_p0"]["accepted"])
        self.assertTrue(gate["heap_p0_start"]["accepted"])
        self.assertTrue(gate["heap_p1_start"]["accepted"])
        self.assertFalse(gate["uncached_p2_rejected"]["accepted"])

    def test_mgr_can_callback_is_scif_isr_and_shell_preempts_hdlmfd(self) -> None:
        rtos = self.report["rtos_concurrency_and_tasks"]
        self.assertIn("SCIF hardware ISR", rtos["mgr_can_callback_context"])
        self.assertEqual(rtos["boot_task_count"], EXPECTED_BOOT_TASK_COUNT)
        tasks = {item["name"]: item for item in rtos["key_tasks"]}
        self.assertEqual(tasks["SYS_shell"]["vxworks_priority"], 102)
        self.assertEqual(tasks["HDLMFD_Task"]["vxworks_priority"], 151)
        self.assertLess(
            tasks["SYS_shell"]["vxworks_priority"],
            tasks["HDLMFD_Task"]["vxworks_priority"],
        )
        self.assertTrue(rtos["safety_audit"]["stage1_can_callback_isr_safe"])
        self.assertTrue(rtos["safety_audit"]["stage1_tas_b_deadlock_free"])
        self.assertEqual(
            rtos["safety_audit"]["mfm1_v5_event7_preemption_guard"]["severity"],
            "resolved_in_mfm1_v5",
        )
        self.assertEqual(
            rtos["safety_audit"]["mfm1_v5_event7_preemption_guard"]["preemptor_task"],
            "SYS_shell (VxWorks prio 102)",
        )

    def test_heap_partition_arithmetic_and_mfm1_cycle_budget(self) -> None:
        heap = self.report["heap_and_image_header"]
        self.assertEqual(heap["stock_system_partition_bytes"], STOCK_HEAP_SIZE)
        self.assertEqual(heap["reserved_system_partition_bytes"], RESERVED_HEAP_SIZE)
        self.assertEqual(
            heap["stock_system_partition_bytes"]
            - heap["reserved_system_partition_bytes"],
            4096,
        )
        self.assertEqual(heap["prm_tbl_top"]["text_end"], "0x09f63f70")
        self.assertEqual(heap["prm_tbl_top"]["bss_start"], "0x0a1cf3d0")
        self.assertEqual(heap["prm_tbl_top"]["bss_end"], "0x0eccd510")

        budget = self.report["mfm1_cycle_budget"]
        self.assertLess(
            budget["worker_20ms_worst_case"]["n12_safe_targets"][
                "conservative_percent_of_20ms_tick"
            ],
            1.0,
        )
        self.assertLess(
            budget["worker_20ms_worst_case"]["n17_wire_ceiling"][
                "conservative_percent_of_20ms_tick"
            ],
            1.0,
        )
        self.assertEqual(
            budget["validation_worst_case"]["mfm1_65536b_crc32"]["instructions"],
            655_360,
        )

    def test_bot0001_integrity_zzattrib_exhaustion_and_mode2_routing(self) -> None:
        bot = self.report["bot0001_app_loader_integrity"]
        self.assertFalse(bot["cryptographic_signature_or_manifest"])
        self.assertEqual(bot["fallback_order"], ["APP.BIN", "APP.TMP", "APP.BAK"])
        self.assertEqual(bot["zzattrib_occurrences_in_bot"], 0)
        self.assertEqual(bot["launch_handoff"]["read_entry_p2"], "0x00032980")

        zz = self.report["zzattrib_exhaustion"]
        self.assertEqual(
            zz["total_aligned_literal_refs_in_app"], len(EXPECTED_ZZATTRIB_REFS)
        )
        self.assertEqual(zz["bytes_2_to_7_consumers_in_app"], 0)

        mode2 = self.report["mode_2_cross_family_tails"]
        self.assertEqual(mode2["total_selectors"], PLD_PATH_SELECTOR_COUNT)
        self.assertEqual(
            mode2["installed_family_selector_count"],
            len(EXPECTED_INSTALLED_FAMILY_SELECTORS),
        )
        self.assertEqual(
            mode2["installed_family_selector_count"]
            + mode2["candidate_family_selector_count"]
            + mode2["no_family_prefix_selector_count"],
            PLD_PATH_SELECTOR_COUNT,
        )
        self.assertEqual(
            mode2["cnf_ecu_splash_routing"]["splash_type_selector_0x20_family"],
            "candidate (0x082de190 -> 0x0a683ad0)",
        )
        self.assertEqual(len(self.report["verified_app_regions"]), len(APP_REGIONS))
        self.assertEqual(len(self.report["verified_bot_regions"]), len(BOT_REGIONS))


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import json
from pathlib import Path
import struct
import unittest

from tools.app_runtime_contracts import (
    HVAC_VT_OFFSET,
    build_report,
    hvac_vehicle_type_matches_6141_6142,
    mgr_bt_predicate_model,
    parse_sram_directory,
)

ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = ROOT / "refs" / "app-runtime-contracts-evidence.json"
APP_BIN = ROOT / "work" / "hdd1-root" / "X2J" / "APP" / "APP.BIN"


class AppRuntimeContractsSyntheticTests(unittest.TestCase):
    def test_hvac_vehicle_type_predicate_matches_only_0x6141_and_0x6142(self) -> None:
        matched = [
            vt
            for vt in range(0x10000)
            if hvac_vehicle_type_matches_6141_6142(vt, HVAC_VT_OFFSET)
        ]
        self.assertEqual(matched, [0x6141, 0x6142])
        self.assertFalse(hvac_vehicle_type_matches_6141_6142(0x5245))
        self.assertFalse(hvac_vehicle_type_matches_6141_6142(0x6140))
        self.assertFalse(hvac_vehicle_type_matches_6141_6142(0x6143))
        self.assertFalse(hvac_vehicle_type_matches_6141_6142(0xFFFF))

    def test_mgr_bt_predicate_model_skips_low_grade_and_fails_open_on_error(
        self,
    ) -> None:
        self.assertEqual(mgr_bt_predicate_model(True, 0), 0)  # N2DIN
        self.assertEqual(mgr_bt_predicate_model(True, 1), 0)  # W2DIN
        self.assertEqual(mgr_bt_predicate_model(True, 2), 1)  # M3H
        self.assertEqual(mgr_bt_predicate_model(True, 3), 1)  # PREMIUM
        self.assertEqual(mgr_bt_predicate_model(True, 0x11), 1)  # W2DINM with bit 4 set
        self.assertEqual(
            mgr_bt_predicate_model(False, 0), 1
        )  # fail-open on SYS_InfoRead error

    def test_parse_sram_directory_stops_at_non_sram_terminator(self) -> None:
        base = 0x08002000
        buf = bytearray(0x200)
        buf[0x100:0x108] = b"MMI_UNIT"
        buf[0x110:0x11D] = b"FLEX_AREA_TOP"
        struct.pack_into("<4I", buf, 0x00, base + 0x100, 1, 0xB5FE0150, 448)
        struct.pack_into("<4I", buf, 0x10, base + 0x110, 20, 0xB5FE42E0, 0)
        struct.pack_into("<4I", buf, 0x20, base + 0x120, 0, 0, 0)  # terminator

        entries = parse_sram_directory(bytes(buf), base, base=base)
        self.assertEqual(
            entries,
            [
                {
                    "id": 1,
                    "name": "MMI_UNIT",
                    "sram_va": "0xb5fe0150",
                    "size_bytes": 448,
                },
                {
                    "id": 20,
                    "name": "FLEX_AREA_TOP",
                    "sram_va": "0xb5fe42e0",
                    "size_bytes": 0,
                },
            ],
        )


class AppRuntimeContractsReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))

    def test_sram_layout_and_reset_contract(self) -> None:
        self.assertEqual(self.report["schema_version"], 1)
        self.assertEqual(
            self.report["safety"],
            {"source_images_modified": False, "hardware_accessed": False},
        )
        self.assertEqual(len(self.report["verified_regions"]), 20)

        sram = self.report["sram_layout_and_reset_contract"]
        self.assertEqual(sram["schema_tag_x2j"], "X2J02-00")
        self.assertEqual(sram["schema_tag_x2ed"], "X2J03-00")
        self.assertEqual(sram["x2j_entry_count"], 63)
        self.assertEqual(sram["x2ed_entry_count"], 62)
        self.assertEqual(sram["entries_only_in_x2j"], ["EMS"])
        self.assertEqual(sram["entries_only_in_x2ed"], [])
        self.assertEqual(sram["minor_reset"]["clear_start_va"], "0xb5fe42e0")
        self.assertEqual(sram["minor_reset"]["clear_size_bytes"], 0x1AD00)
        self.assertEqual(sram["major_reset"]["clear_start_va"], "0xb5fe0000")
        self.assertEqual(sram["major_reset"]["clear_size_bytes"], 0x1FFF0)
        self.assertEqual(sram["total_fixed_growth_bytes"], 1936)
        self.assertEqual(sram["flex_area_top_x2j"], "0xb5fe42e0")
        self.assertEqual(sram["flex_area_top_x2ed"], "0xb5fe4a70")
        self.assertFalse(sram["sys_cnf_config_table_stored_in_sram"])

    def test_hvac_vehicle_type_consumers(self) -> None:
        hvac = self.report["hvac_vehicle_type_consumers"]
        self.assertFalse(hvac["affects_gtr_0x5245"])
        self.assertEqual(len(hvac["consumers"]), 2)
        for c in hvac["consumers"]:
            self.assertEqual(c["sys_cnf_data_id"], 1)
            self.assertEqual(c["matched_vehicle_types"], ["0x6141", "0x6142"])
            self.assertFalse(c["matches_0x5245"])

    def test_tlog_iom_stg_usb_binding(self) -> None:
        tlog = self.report["tlog_iom_stg_binding"]
        self.assertEqual(
            tlog["complete_register_device_literal_refs"],
            ["0x0843daa4", "0x0864b468", "0x089db034"],
        )
        self.assertFalse(tlog["legacy_cf_dev_no_5_registered"])
        self.assertEqual(tlog["tlog_dev_no"], 7)
        self.assertEqual(tlog["tlog_resolved_prefix"], "/x")
        self.assertEqual(tlog["tlog_resolved_full_root"], "/x/MFD/TLOG")
        self.assertTrue(tlog["tlog_uses_native_usb_datavol_slot_3"])
        self.assertEqual(tlog["ordinary_time_dev_no"], 4)
        self.assertEqual(
            tlog["ordinary_time_resolved_full_root"], "/dev4/USER/MFD/TIME"
        )

    def test_mgr_bt_predicate_and_dvd_record_0_registration(self) -> None:
        md = self.report["mgr_bt_and_dvd_registration"]
        bt = md["mgr_bt_predicate"]
        self.assertEqual(bt["function_va"], "0x091d6ce8")
        self.assertEqual(bt["sys_info_data_id"], "0x3e")
        self.assertEqual(bt["parameter_name"], "NaviType_Const")
        self.assertEqual(bt["non_low_log_euc_jp"], "LOW以外")

        dvd = md["dvd_record_0_registration"]
        self.assertEqual(dvd["sys_load_root_init_va"], "0x082dc8e8")
        self.assertEqual(dvd["pld_init_background_state_va"], "0x082dc7f4")
        self.assertEqual(dvd["record_index"], 0)
        self.assertEqual(dvd["control_block_global_va"], "0x0cbfecc4")
        self.assertTrue(dvd["unconditionally_registered_at_startup"])

    def test_live_regeneration_matches_tracked_report(self) -> None:
        if not APP_BIN.is_file():
            self.skipTest("Local extracted HDD1 APP.BIN is not present")
        self.assertEqual(build_report(ROOT), self.report)


if __name__ == "__main__":
    unittest.main()

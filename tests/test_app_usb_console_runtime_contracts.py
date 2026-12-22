from __future__ import annotations

import json
from pathlib import Path
import unittest

from tools.app_sh4_core_bot_contracts import DEFAULT_APP_PATH, DEFAULT_BOT_PATH
from tools.app_usb_console_runtime_contracts import (
    APP_REGIONS,
    BOT_REGIONS,
    DEFAULT_OUTPUT_PATH,
    EXPECTED_CONSOLE_MODE_REFS,
    EXPECTED_HMI_SRC_BASE_REFS,
    EXPECTED_SHELL_GATE_REFS,
    EXPECTED_USB_MFG,
    EXPECTED_USB_PID,
    EXPECTED_USB_PRODUCT,
    EXPECTED_USB_VID,
    HMI_SOURCE_TABLE_SLOTS,
    analyze_contracts,
)

ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = ROOT / DEFAULT_OUTPUT_PATH
APP_PATH = ROOT / DEFAULT_APP_PATH
BOT_PATH = ROOT / DEFAULT_BOT_PATH


class AppUsbConsoleRuntimeContractsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = json.loads(REPORT_PATH.read_text(encoding="utf-8"))

    def test_checked_in_report_matches_live_binary_verification(self) -> None:
        if not (APP_PATH.is_file() and BOT_PATH.is_file()):
            self.skipTest("local APP.BIN or BOT0001 working copy not present")
        live = analyze_contracts(APP_PATH, BOT_PATH)
        self.assertEqual(self.report, live)

    def test_usb_cdc_descriptors_tty_and_same_boot_hotswap(self) -> None:
        cdc = self.report["usb_cdc_and_hotswap"]
        fs = cdc["device_descriptors"]["full_speed"]
        hs = cdc["device_descriptors"]["high_speed"]
        self.assertEqual(fs["vendor_id"], f"0x{EXPECTED_USB_VID:04x}")
        self.assertEqual(fs["product_id"], f"0x{EXPECTED_USB_PID:04x}")
        self.assertEqual(hs["vendor_id"], fs["vendor_id"])
        self.assertEqual(hs["product_id"], fs["product_id"])
        self.assertEqual(cdc["strings"]["manufacturer"], EXPECTED_USB_MFG)
        self.assertEqual(cdc["strings"]["product"], EXPECTED_USB_PRODUCT)
        self.assertTrue(cdc["configuration"]["self_powered"])
        self.assertEqual(cdc["tty_line_discipline"]["device_path"], "/tyCo/usb")
        self.assertEqual(cdc["tty_line_discipline"]["ring_buffer_bytes"], 2048)
        self.assertEqual(
            len(cdc["activation_entry_points"]["all_u32_refs_in_app"]),
            len(EXPECTED_CONSOLE_MODE_REFS),
        )
        self.assertTrue(
            cdc["same_boot_hotswap_verdict"][
                "stage1_mfm1_mfdp_preserved_across_usb_to_cdc"
            ]
        )

    def test_production_console_strap_and_usb_bypass(self) -> None:
        console = self.report["production_console_gates"]
        self.assertEqual(console["hardware_strap_register"], "0xb80f0022")
        self.assertTrue(
            console["mmu_text_protection_strap"][
                "sys_hw_init_312b_identical_between_app_and_bot"
            ]
        )
        self.assertFalse(
            console["mmu_text_protection_strap"][
                "production_mmu_text_write_protection_enabled"
            ]
        )
        shell = console["sys_shell_production_availability"]
        self.assertTrue(shell["spawned_on_production_units"])
        self.assertTrue(shell["usb_cdc_bypasses_serial_strap_disable"])
        self.assertEqual(len(shell["skip_flag_refs"]), len(EXPECTED_SHELL_GATE_REFS))
        self.assertEqual(shell["vxworks_tshell_init_callers"], 0)
        gates = console["command_handler_production_gates"]
        self.assertFalse(gates["mfd_0x091e1028_has_mode_gate"])
        self.assertTrue(gates["mfd_p1_5_input_value_available_when_console_attached"])
        self.assertFalse(gates["sys_0x082c0100_has_mode_gate"])

    def test_hmi_source_table_lifetime_and_pld_object5_seam(self) -> None:
        hmi = self.report["hmi_source_table_lifetime"]
        self.assertEqual(hmi["slot_count"], HMI_SOURCE_TABLE_SLOTS)
        self.assertEqual(hmi["initial_nonzero_words_in_app_bin"], 0)
        self.assertEqual(
            len(hmi["exhaustive_aligned_u32_refs_in_span"]["0x0a1709e0"]),
            len(EXPECTED_HMI_SRC_BASE_REFS),
        )
        self.assertFalse(hmi["cleared_on_ign_off"])
        self.assertFalse(hmi["cleared_on_page_or_sheet_switch"])
        self.assertFalse(hmi["cleared_or_saved_by_mtrinfo_dat"])

        pld = self.report["pld_object5_usb_seam"]
        self.assertEqual(len(pld["three_required_patch_points"]), 3)
        self.assertEqual(pld["three_required_patch_points"][0]["stock_word"], "0xe901")
        self.assertTrue(pld["stock_dvd_rollback_untouched"])
        self.assertEqual(len(self.report["verified_app_regions"]), len(APP_REGIONS))
        self.assertEqual(len(self.report["verified_bot_regions"]), len(BOT_REGIONS))


if __name__ == "__main__":
    unittest.main()

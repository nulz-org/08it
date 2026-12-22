from __future__ import annotations

from functools import lru_cache
import json
from pathlib import Path
from typing import Any
import unittest

from tools.app_update_path import (
    APP_RELEASE_LITERALS,
    DEDICATED_PERIPHERAL_UPDATE_LITERALS,
    DVD_MECHANISM_HANDLER_TABLE,
    DVD_RECOGNITION_STATUS_TABLE,
    FLASH_SOURCE_BRIDGE_LITERALS,
    LOADING_JOURNAL_LITERALS,
    LOADING_JOURNAL_STATUS_FIELDS,
    LOADING_MODE_LITERALS,
    MAGIC_LOADING_DIRECTORY_SELECTORS,
    MAGIC_LOADING_LITERALS,
    PACKAGE_DEVICE_TRANSITIONS,
    PACKAGE_METADATA_LITERALS,
    PLD_APP_DSP_XTP_EVENT_TABLES,
    PLD_APP_DSP_XTP_STATE_TABLE,
    PLD_BACKGROUND_ECU_ALTERNATE_RECORDS,
    PLD_BACKGROUND_ECU_DEFAULT_RECORDS,
    PLD_CLASSIFIED_STATE_TABLES,
    PLD_COMPONENT_HANDLER_TABLE,
    PLD_FLASH_MODE_DIRECTORY,
    PLD_FLASH_MODE_SEQUENCES,
    PLD_FLASH_SOURCE_BRIDGE_COMPONENTS,
    PLD_MAIN_MODE_DIRECTORY,
    PLD_MAIN_MODE_SEQUENCES,
    PLD_NAVI_MODE_DIRECTORY,
    PLD_NAVI_MODE_SEQUENCES,
    PLD_PATH_SELECTORS,
    PLD_PERIPHERAL_COMPONENTS,
    PLD_SEQUENCE_LITERALS,
    PLD_STATE_NAME_TABLE,
    PROGRAM_DISC_LITERALS,
    REGIONS,
    ROOT_SYSTEM_TASK_LITERALS,
    SOURCE_BRIDGE_LITERALS,
    STAGED_HANDLER_TABLE,
    STAGING_LITERALS,
    SYS_LOAD_DRIVE_INFO_LITERALS,
    SYS_LOAD_LOADING_TABLE,
    SYS_LOAD_OPERATOR_LITERALS,
    SYS_LOAD_OPERATOR_TABLES,
    SYS_LOAD_RESTART_LITERALS,
    SYS_LOAD_SAFE_TABLES,
    SYS_LOAD_STATE_HANDLERS,
    SYSTEM_CTRL_DISPATCH_LITERALS,
    SYSTEM_CTRL_HIGH_STATE_TABLES,
    SYSTEM_CTRL_POWER_LOW2_HANDLERS,
    SYSTEM_CTRL_POWER_LOW3_HANDLERS,
    SYSTEM_CTRL_POWER_LOW4_HANDLERS,
    SYSTEM_CTRL_POWER_LOW_STATE_TABLES,
    SYSTEM_LOW_LEVEL_RESET_LITERALS,
    SYSTEM_POWER_COMPLETION_LITERALS,
    SYSTEM_POWER_REBOOT_LITERALS,
    SYSTEM_REBOOT_LITERALS,
    TRANSPORT_LITERALS,
    USB_BOOTSTRAP_PATH,
    USB_BOUNDED_READ_CAPACITY,
    USB_MAXIMUM_PAYLOAD_BYTES,
    USB_STATE_TABLES,
    ZZATTRIB_OPAQUE_TAIL_OFFSET,
    ZZATTRIB_OPAQUE_TAIL_SIZE,
    ZZATTRIB_SORT_VALUES,
)

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_PATH = ROOT / "refs" / "app-update-path-evidence.json"


@lru_cache(maxsize=1)
def _load_evidence() -> dict[str, Any]:
    return json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))


class AppUpdatePathEvidenceTests(unittest.TestCase):
    @property
    def report(self) -> dict[str, Any]:
        return _load_evidence()

    def test_checked_evidence_package_metadata(self) -> None:
        report = self.report
        self.assertEqual(report["schema_version"], 32)
        self.assertEqual(
            report["input"]["sha256"],
            "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6",
        )
        self.assertEqual(
            [item["id"] for item in report["verified_regions"]],
            [item.identifier for item in REGIONS],
        )
        metadata = report["package_metadata_contract"]
        self.assertEqual(
            [item["id"] for item in metadata["verified_literals"]],
            [item.identifier for item in PACKAGE_METADATA_LITERALS],
        )
        self.assertEqual(
            metadata["zzattrib_reception"]["minimum_callback_payload_bytes"],
            8,
        )
        self.assertEqual(
            metadata["zzattrib_reception"]["primary_variant"]["state"],
            3,
        )
        self.assertEqual(
            metadata["zzattrib_reception"]["secondary_variant"]["state"],
            20,
        )
        self.assertFalse(
            metadata["zzattrib_reception"]["secondary_variant"][
                "payload_field_used_for_stored_value"
            ]
        )
        first_word = metadata["zzattrib_reception"]["first_word_behavior"]
        self.assertEqual(first_word["sort_values"], list(ZZATTRIB_SORT_VALUES))
        self.assertEqual(first_word["sort_action"], "sort_ver_text_descending")
        self.assertEqual(
            first_word["other_value_action"],
            "preserve_directory_scan_order",
        )
        self.assertEqual(first_word["safe_marker"]["value"], "0x3030")
        opaque_tail = metadata["zzattrib_reception"]["opaque_tail"]
        self.assertEqual(opaque_tail["offset"], ZZATTRIB_OPAQUE_TAIL_OFFSET)
        self.assertEqual(opaque_tail["size_bytes"], ZZATTRIB_OPAQUE_TAIL_SIZE)
        self.assertFalse(opaque_tail["read_by_primary_callback"])
        self.assertFalse(opaque_tail["read_by_secondary_callback"])
        self.assertEqual(
            opaque_tail["construction_policy"],
            "preserve exact acquired zero bytes",
        )
        self.assertEqual(metadata["app_directory_index"]["capacity_records"], 20)
        fields = metadata["app_directory_index"]["fields"]
        self.assertEqual(
            [item["id"] for item in fields],
            ["fpass", "cond1", "ver_text", "sum"],
        )
        self.assertEqual(fields[1]["app_file_source_offset"], "0x00000110")
        self.assertEqual(fields[2]["app_file_source_offset"], "0x00000160")
        self.assertEqual(fields[3]["file_read_offset"], -4)

    def test_checked_evidence_release_disc_and_loading_mode(self) -> None:
        report = self.report
        release = report["app_release_contract"]
        self.assertEqual(release["installed_release"]["value"], "X2J92044")
        self.assertEqual(release["record_ordering"]["order"], "ver_text descending")
        self.assertFalse(release["automated_same_or_higher_rejection"])
        self.assertTrue(
            all(
                not consumer["branches_on_release_class"]
                for consumer in release["hmi_consumers"]
            )
        )
        self.assertEqual(
            [item["id"] for item in release["verified_literals"]],
            [item.identifier for item in APP_RELEASE_LITERALS],
        )
        program_disc = report["program_disc_contract"]
        self.assertEqual(program_disc["metadata_path"], "/MMAIN001.DAT")
        self.assertEqual(program_disc["acceptance_marker"]["required_value"], "XANAVI")
        self.assertEqual(
            [item["id"] for item in program_disc["verified_literals"]],
            [item.identifier for item in PROGRAM_DISC_LITERALS],
        )
        loading_mode = report["loading_mode_contract"]
        self.assertEqual(
            loading_mode["candidate_family"]["boot_file_offset"],
            "0x000110dc",
        )
        self.assertEqual(loading_mode["comparison"]["width_bytes"], 3)
        self.assertEqual(loading_mode["comparison"]["normal"]["mode"], 0)
        self.assertEqual(loading_mode["comparison"]["magic"]["mode"], 2)
        self.assertEqual(
            loading_mode["family_path_sources"]["candidate"]["buffer_address"],
            "0x0a683ad0",
        )
        self.assertEqual(
            loading_mode["family_path_sources"]["installed"]["buffer_address"],
            "0x0a683ad4",
        )
        magic = loading_mode["magic_preparation"]
        self.assertEqual(magic["path_capacity_bytes"], 0x100)
        self.assertEqual(
            [item["selector"] for item in magic["directories_in_call_order"]],
            [f"0x{item.selector:02x}" for item in MAGIC_LOADING_DIRECTORY_SELECTORS],
        )
        self.assertEqual(
            [item["x2e_example_path"] for item in magic["directories_in_call_order"]],
            ["/X2E", "/X2E/APP", "/X2E/DSP", "/X2E/XTP"],
        )
        self.assertTrue(
            all(
                item["storage_selector"] == 1
                for item in magic["directories_in_call_order"]
            )
        )
        self.assertTrue(
            all(
                not item["directory_create_result_checked"]
                for item in magic["directories_in_call_order"]
            )
        )
        self.assertEqual(
            [item["id"] for item in magic["verified_literals"]],
            [item.identifier for item in MAGIC_LOADING_LITERALS],
        )
        self.assertEqual(
            [item["text"] for item in magic["verified_strings"]],
            ["APP", "DSP", "XTP"],
        )
        separation = loading_mode["path_domain_separation"]
        self.assertEqual(separation["outer_package_gate"], "/ZZPROG/X2J")
        self.assertEqual(
            separation["cross_family_example"]["prepared_directories"],
            ["/X2E", "/X2E/APP", "/X2E/DSP", "/X2E/XTP"],
        )
        self.assertEqual(
            [item["id"] for item in loading_mode["verified_literals"]],
            [item.identifier for item in LOADING_MODE_LITERALS],
        )

    def test_checked_evidence_staged_update(self) -> None:
        report = self.report
        staged = report["staged_update_contract"]
        flash_bridge = staged["flash_source_to_destination_bridge"]
        self.assertEqual(
            flash_bridge["component_entry_region_id"],
            "pld_standard_component_entry",
        )
        self.assertEqual(
            [item["id"] for item in flash_bridge["event_tables"]],
            [
                item.event_table.identifier
                for item in PLD_FLASH_SOURCE_BRIDGE_COMPONENTS
            ],
        )
        self.assertEqual(
            [
                (item["id"], item["state_id"], item["component_id"])
                for item in flash_bridge["components"]
            ],
            [("SKIN", 5, 2), ("BOT", 6, 3), ("SPLASH", 7, 4)],
        )
        self.assertEqual(
            [item["source"]["family_domain"] for item in flash_bridge["components"]],
            ["outer_wrapper", "outer_wrapper", "installed_family"],
        )
        self.assertEqual(
            flash_bridge["components"][0]["source"]["directory"],
            "/ZZPROG/X2J/SKIN",
        )
        self.assertEqual(
            flash_bridge["components"][0]["destination"]["x2e_active_path"],
            "/X2E/SKIN",
        )
        self.assertEqual(
            flash_bridge["components"][1]["source"]["resolved_path_expression"],
            "/ZZPROG/X2J/BOT/<first ordinary file>",
        )
        self.assertEqual(
            flash_bridge["components"][1]["destination"]["x2e_active_path"],
            "/X2E/BOT/BOT.BIN",
        )
        self.assertEqual(
            flash_bridge["components"][2]["source"]["source_object"],
            1,
        )
        self.assertEqual(
            flash_bridge["components"][2]["source"]["resolved_path_expression"],
            ("/{installed_bot_family}/SKIN/SPLASH/TYPE<n>/<first ordinary file>"),
        )
        self.assertTrue(
            flash_bridge["cross_family_same_pass_observation"][
                "candidate_and_installed_domains_are_distinct"
            ]
        )
        self.assertEqual(
            [item["id"] for item in flash_bridge["verified_literals"]],
            [item.identifier for item in FLASH_SOURCE_BRIDGE_LITERALS],
        )
        self.assertEqual(
            [item["text"] for item in flash_bridge["verified_strings"]],
            ["BOT", "BOT.BIN", "SPLASH", "TYPE", "%s%d"],
        )
        bridge = staged["source_to_destination_bridge"]
        self.assertEqual(
            bridge["session_context"]["operator_source_root"],
            "/ZZPROG/X2J",
        )
        self.assertEqual(
            [field["offset"] for field in bridge["source_descriptor"]["fields"]],
            ["0x00", "0x04", "0x08", "0x0c"],
        )
        self.assertEqual(
            bridge["component_dispatch"]["event_tables"]["values"],
            [f"0x{value:08x}" for value in PLD_APP_DSP_XTP_EVENT_TABLES.values],
        )
        self.assertEqual(
            [
                (item["id"], item["state_id"], item["component_id"])
                for item in bridge["components"]
            ],
            [("APP", 10, 6), ("DSP", 11, 7), ("XTP", 12, 8)],
        )
        self.assertEqual(
            [item["source"]["kind"] for item in bridge["components"]],
            [
                "selected_candidate_record_path",
                "first_ordinary_file",
                "first_ordinary_file",
            ],
        )
        self.assertEqual(
            [item["destination"]["x2e_example_path"] for item in bridge["components"]],
            ["/X2E/APP/APP.TMP", "/X2E/DSP/DSP.TMP", "/X2E/XTP/XTP.TMP"],
        )
        self.assertEqual(
            [item["id"] for item in bridge["verified_literals"]],
            [item.identifier for item in SOURCE_BRIDGE_LITERALS],
        )
        self.assertEqual(
            [(item["id"], item["component_id"]) for item in staged["components"]],
            [("APP", 6), ("DSP", 7), ("XTP", 8)],
        )
        self.assertEqual(staged["dispatcher"]["start_index"], 0)
        self.assertEqual(
            staged["dispatcher"]["handler_table"]["values"],
            [f"0x{address:08x}" for address in STAGED_HANDLER_TABLE.values],
        )
        self.assertEqual(
            [item["id"] for item in staged["verified_literals"]],
            [item.identifier for item in STAGING_LITERALS],
        )
        journal = staged["journal"]
        self.assertEqual(journal["path"], "/LOADING.DAT")
        self.assertEqual(journal["size_bytes"], 0x5C)
        self.assertIsNone(journal["substep_index_field"])
        self.assertEqual(
            [item["id"] for item in journal["status_fields"]],
            [item.identifier for item in LOADING_JOURNAL_STATUS_FIELDS],
        )
        self.assertEqual(
            [item["id"] for item in journal["verified_literals"]],
            [item.identifier for item in LOADING_JOURNAL_LITERALS],
        )
        interruption = staged["interruption_model"]
        self.assertEqual(interruption["completed_step_counts_without_active_file"], [4])
        self.assertEqual(
            interruption["previous_version_present_through_completed_steps"], 5
        )
        self.assertFalse(interruption["final_previous_version_present"])
        self.assertEqual(
            staged["file_sequence"]["normal_completion"],
            {"active": "candidate", "backup": "candidate"},
        )

    def test_checked_evidence_pld_component_sequence(self) -> None:
        report = self.report
        pld = report["pld_component_sequence_contract"]
        state_model = pld["state_model"]
        self.assertEqual(len(state_model["states"]), 27)
        self.assertEqual(
            state_model["state_name_table"]["values"],
            [f"0x{value:08x}" for value in PLD_STATE_NAME_TABLE.values],
        )
        self.assertEqual(
            state_model["component_handler_table"]["values"],
            [f"0x{value:08x}" for value in PLD_COMPONENT_HANDLER_TABLE.values],
        )
        sequences = pld["component_sequences"]
        for key, directory, specs in (
            ("main", PLD_MAIN_MODE_DIRECTORY, PLD_MAIN_MODE_SEQUENCES),
            ("flash", PLD_FLASH_MODE_DIRECTORY, PLD_FLASH_MODE_SEQUENCES),
            ("navi", PLD_NAVI_MODE_DIRECTORY, PLD_NAVI_MODE_SEQUENCES),
        ):
            self.assertEqual(sequences[key]["directory"]["id"], directory.identifier)
            self.assertEqual(
                [item["mode"] for item in sequences[key]["modes"]],
                [item.mode for item in specs],
            )
        self.assertEqual(
            sequences["normal_mode_0"]["main_states"],
            ["before_proc", "flash", "navi", "after_proc", "language"],
        )
        self.assertEqual(
            sequences["normal_mode_0"]["navi_states"],
            [
                "app",
                "dsp",
                "xtp",
                "ecu",
                "audio",
                "equalizer",
                "hd_radio",
                "xm_radio",
                "display",
                "dtv_program",
                "dtv_data",
                "subcpu",
                "ecu_after",
                "config",
            ],
        )
        self.assertEqual(
            sequences["cross_family_mode_2"]["ordering_difference"],
            "NAVI precedes FLASH",
        )
        staged_components = pld["app_dsp_xtp_substate_machine"]
        self.assertEqual(
            staged_components["table"]["values"],
            [f"0x{value:08x}" for value in PLD_APP_DSP_XTP_STATE_TABLE.values],
        )
        self.assertEqual(
            [
                item["journal_status"]
                for item in staged_components["missing_source_results"]
            ],
            ["ERROR", "SKIP", "SKIP"],
        )
        classified = pld["classified_component_state_machines"]
        self.assertEqual(
            [item["id"] for item in classified["tables"]],
            [item.identifier for item in PLD_CLASSIFIED_STATE_TABLES],
        )
        policies = {item["id"]: item for item in classified["missing_source_policies"]}
        self.assertEqual(policies["BOT"]["missing_next_substate"], 8)
        self.assertEqual(
            policies["SPLASH"]["actions"], {"0": "skip", "2": "skip", "3": "skip"}
        )
        self.assertEqual(policies["SPLASH_ONLY"]["actions"], {"5": "error"})
        self.assertEqual(
            policies["LANG"]["requirements"], {"0": "optional", "2": "optional"}
        )
        self.assertEqual(policies["ECU"]["missing_next_substate"], 2)
        self.assertEqual(
            policies["AUDIO"]["actions"],
            {"0": "skip", "1": "skip", "2": "skip", "3": "skip"},
        )
        self.assertEqual(
            policies["AUDIO"]["support_region_ids"],
            [
                "pld_peripheral_descriptor_file_lookup",
                "pld_peripheral_descriptor_iterator",
            ],
        )
        self.assertEqual(
            policies["SUBCPU"]["requirements"],
            {"0": "optional", "1": "optional", "2": "optional", "3": "optional"},
        )
        self.assertEqual(
            classified["additional_source_failure_outcomes"],
            [
                {
                    "component_id": 9,
                    "id": "ECU_NO_MEDIUM",
                    "source_handler_address": "0x082e26b4",
                    "condition": "source open reports no medium",
                    "result_code": 1,
                    "next_substate": 6,
                    "selected_modes": [0, 1, 2, 3, 4],
                    "actions": {
                        "0": "error",
                        "1": "error",
                        "2": "error",
                        "3": "error",
                        "4": "error",
                    },
                }
            ],
        )
        self.assertEqual(
            [
                item["component_id"]
                for item in classified["non_source_control_components"]
            ],
            [0, 1, 18, 20],
        )
        self.assertEqual(classified["unclassified_component_ids"], [])
        self.assertEqual(
            classified["full_mode_0_and_2"],
            {
                "required_when_scheduled": ["APP"],
                "optional_when_absent": [
                    "SKIN",
                    "BOT",
                    "SPLASH",
                    "DSP",
                    "XTP",
                    "ECU",
                    "AUDIO",
                    "EQU",
                    "HDRADIO",
                    "XMRADIO",
                    "DISP",
                    "DTV_PROGRAM",
                    "DTV_DATA",
                    "SUBCPU",
                    "CNF",
                    "LANG",
                ],
            },
        )
        self.assertEqual(
            [item["id"] for item in pld["verified_literals"]],
            [item.identifier for item in PLD_SEQUENCE_LITERALS],
        )

    def test_checked_evidence_pld_peripheral(self) -> None:
        report = self.report
        peripheral = report["pld_peripheral_contract"]
        path_builder = peripheral["logical_path_builder"]
        self.assertEqual(
            [item["selector"] for item in path_builder["selectors"]],
            [f"0x{item.selector:02x}" for item in PLD_PATH_SELECTORS],
        )
        self.assertEqual(
            [item["logical_path"] for item in path_builder["selectors"]],
            [
                "/X2J/ECU_UP",
                "/X2J/ECU_UP/AUDIO",
                "/X2J/ECU_UP/AUDIO/PROG",
                "/X2J/ECU_UP/AUDIO/EQU",
                "/X2J/ECU_UP/AUDIO/HDRADIO",
                "/X2J/ECU_UP/AUDIO/XMRADIO",
                "/X2J/ECU_UP/DISP",
                "/X2J/ECU_UP/DTV",
                "/X2J/ECU_UP/DTV/PROG",
                "/X2J/ECU_UP/DTV/DATA",
                "/X2J/ECU_UP/SUB_CPU",
                "/X2J/ECU_UP/DVD_MEC",
                "/X2J/ECU_UP/BTFW",
            ],
        )
        self.assertEqual(
            [item["component_id"] for item in peripheral["components"]],
            [item.component_id for item in PLD_PERIPHERAL_COMPONENTS],
        )
        components = {item["id"]: item for item in peripheral["components"]}
        self.assertEqual(components["AUDIO"]["selector_byte"], "0x01")
        self.assertEqual(components["XMRADIO"]["protocol_selector"], "0x13")
        self.assertEqual(
            components["DISP"]["version_gate_region_id"],
            "pld_display_version_gate",
        )
        self.assertEqual(
            components["SUBCPU"]["logical_path"],
            "/X2J/ECU_UP/SUB_CPU",
        )
        self.assertEqual(
            peripheral["container"]["segment_count_range"],
            [1, 128],
        )
        self.assertEqual(
            peripheral["container"]["checksum"]["word_byte_order"],
            "big-endian",
        )
        self.assertTrue(peripheral["container"]["checksum"]["fixture"]["valid"])

    def test_checked_evidence_dedicated_peripheral_update(self) -> None:
        report = self.report
        dedicated = report["dedicated_peripheral_update_contract"]
        self.assertFalse(
            dedicated["pld_schedule_relation"][
                "dvd_mechanism_is_pld_peripheral_component"
            ]
        )
        self.assertFalse(
            dedicated["pld_schedule_relation"][
                "bluetooth_firmware_is_pld_peripheral_component"
            ]
        )
        self.assertEqual(
            [
                item["request_selector"]
                for item in dedicated["source_path_router"]["request_selectors"]
            ],
            [9, 10],
        )
        self.assertEqual(
            dedicated["completion_bridge"]["component_selectors"],
            {"dvd_mechanism": 0, "bluetooth_firmware": 1},
        )
        background = dedicated["background_package_trigger"]
        self.assertEqual(background["record_count"], 2)
        self.assertEqual(background["record_stride_bytes"], 0x110)
        self.assertEqual(
            [item["path_selector"] for item in background["records"]],
            ["0x1c", "0x1d"],
        )
        self.assertEqual(
            background["standard_message"],
            {
                "message_type": "0x006d",
                "payload_words_at_offsets_0c_through_18": [0, 0, 0, 0],
                "mode_field_offset": "0x1c",
                "mode_field_value": 0,
                "send_api_address": "0x08209d74",
            },
        )
        self.assertEqual(
            [item["id"] for item in dedicated["verified_tables"]],
            [
                PLD_BACKGROUND_ECU_DEFAULT_RECORDS.identifier,
                PLD_BACKGROUND_ECU_ALTERNATE_RECORDS.identifier,
            ],
        )
        dvd = dedicated["dvd_mechanism"]
        self.assertEqual(
            [
                (item["state"], item["event_index"], item["handler_pool_index"])
                for item in dvd["dispatcher"]["transitions"]
            ],
            [
                (1, 12, 0x0A),
                (32, 3, 0x2D),
                (34, 13, 0x2E),
                (35, 14, 0x0B),
                (35, 19, 0x30),
            ],
        )
        self.assertEqual(dvd["package_trigger"]["message_type"], "0x006d")
        self.assertEqual(dvd["package_trigger"]["actions"]["next_state"], 32)
        self.assertEqual(
            dvd["source_open_trigger"]["mechanism_status"],
            "0x0000d002",
        )
        self.assertEqual(dvd["start"]["source_path_request_selector"], 9)
        self.assertEqual(dvd["write"]["successful_dispatch_next_state"], 35)
        self.assertEqual(
            dvd["completion"]["normal_trigger"],
            {
                "incoming_message_type": "0x04d3",
                "mechanism_status": "0x0000d008",
                "raw_event": "0x100e",
                "event_index": 14,
                "required_state": 35,
                "handler_pool_index": 0x0B,
            },
        )
        self.assertEqual(
            dvd["dispatcher"]["exact_handler_pool_index_occurrences"]["0x0b"],
            [
                {"state": 1, "event_index": 14},
                {"state": 35, "event_index": 14},
            ],
        )
        self.assertEqual(dvd["completion"]["success_handoff"]["first_argument"], 0)
        self.assertEqual(
            dvd["completion"]["retry_exhaustion"]["first_argument"],
            1,
        )
        btfw = dedicated["bluetooth_firmware"]
        self.assertEqual(
            btfw["runtime_control_registration"]["background_record_index"],
            1,
        )
        self.assertEqual(btfw["package_trigger"]["message_type"], "0x006d")
        self.assertEqual(
            btfw["package_trigger"]["predicate_nonzero_branch"]["internal_event_index"],
            22,
        )
        self.assertEqual(
            btfw["package_trigger"]["predicate_nonzero_branch"]["dispatcher_address"],
            "0x091dabc0",
        )
        self.assertEqual(btfw["dispatcher"]["start_event_index"], 22)
        self.assertEqual(btfw["dispatcher"]["start_statuses"], [0, 1])
        self.assertFalse(btfw["start"]["debug_mode"]["reports_to_system_load"])
        self.assertTrue(btfw["start"]["standard_mode"]["reports_to_system_load"])
        self.assertEqual(
            [item["role"] for item in btfw["orchestrator"]["source_readers"]],
            ["sub firmware", "motor firmware"],
        )
        self.assertEqual(
            [item["id"] for item in dedicated["verified_literals"]],
            [item.identifier for item in DEDICATED_PERIPHERAL_UPDATE_LITERALS],
        )

    def test_checked_evidence_operator_program_load(self) -> None:
        report = self.report
        operator = report["operator_program_load_contract"]
        self.assertEqual(operator["entry"]["initialized_sys_load_mode"], 1)
        self.assertEqual(operator["entry"]["selected_source_object"], 6)
        self.assertEqual(operator["entry"]["selected_source_meaning"], "DVD")
        self.assertEqual(
            operator["entry"]["media_event"]["action"],
            "select_dvd_and_enter_file_reading",
        )
        self.assertEqual(operator["operator_confirmation"]["accepted_action"], 4)
        self.assertEqual(operator["operator_confirmation"]["event_index"], 6)
        self.assertEqual(
            operator["backup_and_preprocess"]["backup"]["response_event_index"],
            9,
        )
        self.assertEqual(
            operator["pld_request"]["operator_values"],
            {
                "sys_load_mode": 1,
                "source_object": 6,
                "source_meaning": "DVD",
                "source_path": "/ZZPROG/X2J",
            },
        )
        self.assertEqual(operator["pld_request"]["bound_operator_pld_load_mode"], 0)
        self.assertEqual(operator["mode_binding"]["storage_address"], "0x0a6825f4")
        self.assertEqual(
            operator["recovery_separation"]["result_one_action"]["next_state"],
            16,
        )
        safe_pipeline = operator["recovery_separation"]["safe_candidate_pipeline"]
        self.assertEqual(
            [item["state"] for item in safe_pipeline],
            [16, 17, 18, 19, 20],
        )
        self.assertEqual(safe_pipeline[2]["source_absent_successor"], 19)
        self.assertEqual(safe_pipeline[2]["mode_0_dvd_successor"], 20)
        self.assertEqual(safe_pipeline[-1]["stored_attribute_marker"], "0x3030")
        self.assertFalse(safe_pipeline[-1]["reads_marker_from_payload"])
        self.assertEqual(
            [item["id"] for item in operator["verified_tables"]],
            [
                item.identifier
                for item in (
                    *SYS_LOAD_OPERATOR_TABLES,
                    SYS_LOAD_LOADING_TABLE,
                    *SYS_LOAD_SAFE_TABLES,
                )
            ],
        )
        self.assertEqual(
            [item["id"] for item in operator["verified_literals"]],
            [item.identifier for item in SYS_LOAD_OPERATOR_LITERALS],
        )

    def test_checked_evidence_restart_completion(self) -> None:
        report = self.report
        restart = report["restart_contract"]
        self.assertEqual(
            [item["name"] for item in restart["root_system_tasks"]["tasks"]],
            ["SYS_shell", "SYS_ctrl"],
        )
        self.assertEqual(
            [item["id"] for item in restart["root_system_tasks"]["verified_literals"]],
            [item.identifier for item in ROOT_SYSTEM_TASK_LITERALS],
        )
        dispatch = restart["system_load_dispatch"]
        self.assertEqual(len(dispatch["state_names"]["states"]), 22)
        self.assertEqual(
            dispatch["verified_tables"][0]["values"],
            [f"0x{address:08x}" for address in SYS_LOAD_STATE_HANDLERS.values],
        )
        completion = restart["program_load_completion"]
        self.assertEqual(
            completion["acknowledgement_chain"][-1]["event_index"],
            7,
        )
        self.assertEqual(completion["timer_fallback"]["event_index"], 16)
        self.assertTrue(
            completion["ack_and_timeout_handler_equivalence"]["byte_identical"]
        )
        mode_one = completion["mode_1_restart_owner"]
        self.assertEqual(mode_one["event_index"], 1)
        self.assertEqual(mode_one["required_source_object"], 6)
        self.assertEqual(
            mode_one["payload_actions"],
            {
                "0x10": "request_system_reboot",
                "0x20": "request_disc_eject",
                "other": "stay",
            },
        )
        self.assertEqual(
            mode_one["disc_eject_request"]["diagnostic_name"],
            "IOM_Dsp_ejectDisc",
        )
        drive_info = completion["drive_info_event_contract"]
        self.assertEqual(
            [(item["type"], item["name"]) for item in drive_info["registered_types"]],
            [(0, "DVD"), (1, "legacy CF abstraction")],
        )
        self.assertEqual(drive_info["change_status_mask"], "0x36")
        self.assertEqual(
            [
                (item["value"], item["name"])
                for item in drive_info["subscribed_statuses"]
            ],
            [
                ("0x02", "RECOGCOMP"),
                ("0x04", "EJECTWAY"),
                ("0x10", "NODISC"),
                ("0x20", "LOADINGWAY"),
            ],
        )
        self.assertEqual(
            drive_info["conditional_completion_handshake"],
            [
                {
                    "payload": "0x20",
                    "status": "LOADINGWAY",
                    "action": "request_disc_eject",
                },
                {
                    "payload": "0x10",
                    "status": "NODISC",
                    "action": "request_system_reboot",
                },
            ],
        )
        writer = drive_info["dvd_status_writer"]
        self.assertEqual(
            writer["value_table"]["values"],
            [f"0x{value:08x}" for value in DVD_RECOGNITION_STATUS_TABLE.values],
        )
        self.assertEqual(
            writer["mechanism_handler_table"]["values"],
            [f"0x{value:08x}" for value in DVD_MECHANISM_HANDLER_TABLE.values],
        )
        self.assertEqual(writer["nodisc_producer"]["published_name"], "NODISC")
        self.assertEqual(
            [item["published_name"] for item in writer["loadingway_producers"]],
            ["LOADINGWAY", "LOADINGWAY"],
        )
        self.assertEqual(
            [item["id"] for item in drive_info["verified_literals"]],
            [item.identifier for item in SYS_LOAD_DRIVE_INFO_LITERALS],
        )
        self.assertEqual(
            completion["loading_result_auto_eject"]["condition"]["attribute_value"],
            "0x3030",
        )
        self.assertEqual(
            completion["loading_result_auto_eject"]["zero_attribute_action"],
            "no_eject",
        )
        self.assertEqual(
            completion["loading_result_auto_eject"]["condition"]["attribute_source"],
            "synthetic SAFE_FILE_READING route marker",
        )
        self.assertFalse(
            completion["media_eject_state"]["normal_completion_restart_trigger"]
        )
        self.assertEqual(
            [item["id"] for item in completion["verified_literals"]],
            [item.identifier for item in SYS_LOAD_RESTART_LITERALS],
        )

    def test_checked_evidence_restart_power_and_bot(self) -> None:
        restart = self.report["restart_contract"]
        reboot = restart["system_reboot_request"]
        self.assertEqual(reboot["persistent_marker"]["ascii"], "BOOT")
        self.assertEqual(reboot["message"]["type"], "0x0064")
        self.assertEqual(
            [item["id"] for item in reboot["verified_literals"]],
            [item.identifier for item in SYSTEM_REBOOT_LITERALS],
        )
        ctrl = restart["system_ctrl_power_dispatch"]
        self.assertEqual(ctrl["power_high_state"], 4)
        self.assertEqual(
            ctrl["selected_handlers"],
            {
                "reboot_request": "0x082cc124",
                "shutdown_wait_entry": "0x082cc23c",
                "shutdown_ack": "0x082cb870",
                "shutdown_timeout": "0x082cb9a4",
                "restart_entry": "0x082cbd98",
            },
        )
        self.assertEqual(
            [item["id"] for item in ctrl["verified_tables"]],
            [
                SYSTEM_CTRL_HIGH_STATE_TABLES.identifier,
                SYSTEM_CTRL_POWER_LOW_STATE_TABLES.identifier,
                SYSTEM_CTRL_POWER_LOW2_HANDLERS.identifier,
                SYSTEM_CTRL_POWER_LOW3_HANDLERS.identifier,
                SYSTEM_CTRL_POWER_LOW4_HANDLERS.identifier,
            ],
        )
        self.assertEqual(
            [item["id"] for item in ctrl["verified_literals"]],
            [item.identifier for item in SYSTEM_CTRL_DISPATCH_LITERALS],
        )
        power = restart["system_power_reboot_handler"]
        self.assertEqual(power["accepted_transition"]["request_argument"], 1)
        self.assertEqual(power["accepted_transition"]["deadline_ticks"], 80000)
        self.assertEqual(
            power["stage3_terminal_paths"]["next_low_state"],
            2,
        )
        self.assertTrue(
            all(
                path["finalizer_reached"]
                for path in power["stage3_terminal_paths"]["terminal_models"].values()
            )
        )
        self.assertEqual(
            [item["id"] for item in power["verified_literals"]],
            [item.identifier for item in SYSTEM_POWER_REBOOT_LITERALS],
        )
        self.assertEqual(
            [item["id"] for item in power["completion_verified_literals"]],
            [item.identifier for item in SYSTEM_POWER_COMPLETION_LITERALS],
        )
        app_to_bot = restart["app_to_bot_restart"]
        self.assertEqual(
            app_to_bot["low_level_reset"]["call_target"],
            "0xa0000030",
        )
        self.assertEqual(
            app_to_bot["low_level_reset"]["physical_address"],
            "0x00000030",
        )
        self.assertEqual(
            app_to_bot["low_level_reset"]["bot_file_offset"],
            "0x00000030",
        )
        self.assertEqual(
            [item["id"] for item in app_to_bot["verified_literals"]],
            [item.identifier for item in SYSTEM_LOW_LEVEL_RESET_LITERALS],
        )

    def test_checked_evidence_transport_media_and_usb(self) -> None:
        report = self.report
        transport = report["transport_contract"]
        self.assertEqual(
            [item["id"] for item in transport["verified_literals"]],
            [item.identifier for item in TRANSPORT_LITERALS],
        )
        source_selection = transport["normal_package_source_selection"]
        self.assertEqual(
            [item["id"] for item in source_selection["transitions"]],
            [item.identifier for item in PACKAGE_DEVICE_TRANSITIONS],
        )
        self.assertEqual(source_selection["observed_transition_devices"], [1, 6, 7])
        self.assertTrue(source_selection["classifier_rejects_object_5"])
        self.assertFalse(source_selection["object_5_selected_by_reviewed_transitions"])
        self.assertFalse(source_selection["stock_usb_full_package_available"])
        media_map = transport["data_volume_media_map"]
        self.assertEqual(
            [(item["slot"], item["name"]) for item in media_map["slots"]],
            [(0, "DVD"), (1, "legacy CF"), (2, "HDD"), (3, "USB")],
        )
        self.assertEqual(media_map["pld_object_5_slot"], 1)
        self.assertEqual(media_map["usb_manager_slot"], 3)
        self.assertFalse(media_map["pld_object_5_is_usb"])
        self.assertFalse(media_map["stock_pld_maps_any_object_to_usb"])
        self.assertEqual(media_map["usb_stack"]["mount_entry"], "catFsUsbMount2")
        self.assertEqual(media_map["usb_stack"]["mass_storage_task"], "USB2_mscd")
        self.assertEqual(media_map["usb_stack"]["logical_root"], "/x")
        bootstrap = transport["usb_bootstrap_contract"]
        observed = bootstrap["observed_stock_interfaces"]
        self.assertEqual(observed["data_volume_slot"], 3)
        self.assertEqual(observed["canonical_ready_status"], "0x00000002")
        self.assertEqual(
            observed["accepted_media_types"],
            ["0x00000008", "0x00000009"],
        )
        self.assertEqual(
            [item["id"] for item in observed["state_tables"]],
            [item.identifier for item in USB_STATE_TABLES],
        )
        self.assertEqual(bootstrap["namespace"]["logical_root"], "/x")
        self.assertEqual(
            bootstrap["namespace"]["underlying_mount_device_prefix"],
            "/usb",
        )
        self.assertEqual(
            bootstrap["stock_debug_marker"]["path"],
            "/x/UsbDebugStart.ivanaX",
        )
        self.assertFalse(bootstrap["stock_debug_marker"]["reuse_for_bootstrap"])

    def test_checked_evidence_transport_usb_bootstrap(self) -> None:
        bootstrap = self.report["transport_contract"]["usb_bootstrap_contract"]
        stage0 = bootstrap["selected_stage0"]
        self.assertEqual(stage0["path"], "/x/MFD1")
        self.assertEqual(stage0["maximum_file_bytes"], 1407)
        self.assertEqual(stage0["usb_wrapper_address"], "0x082d9680")
        self.assertEqual(stage0["worker_wrapper_address"], "0x082d96a8")
        self.assertEqual(stage0["initialization_wrapper_address"], "0x082d97ac")
        self.assertEqual(stage0["mfd_initialization_ready_offset"], "0x00000008")
        self.assertEqual(
            stage0["usb_before_mfd_initialization"],
            "reject without file input",
        )
        self.assertTrue(stage0["first_stage1_call_before_publication"])
        self.assertEqual(
            stage0["candidate_output_sha256"],
            "3f087087e173c9beaeada267e126a15c2b2553a20191a262af9b617d70691d9d",
        )
        self.assertFalse(stage0["deployable"])
        self.assertEqual(
            bootstrap["proposed_loader"]["payload_path"],
            USB_BOOTSTRAP_PATH,
        )
        proposed_loader = bootstrap["proposed_loader"]
        self.assertEqual(
            proposed_loader["maximum_payload_bytes"],
            USB_MAXIMUM_PAYLOAD_BYTES,
        )
        self.assertEqual(
            proposed_loader["bounded_read_capacity_bytes"],
            USB_BOUNDED_READ_CAPACITY,
        )
        self.assertEqual(
            proposed_loader["file_api"]["open"]["read_only_call"],
            "open(path, 0, 0)",
        )
        self.assertEqual(
            proposed_loader["file_api"]["read"]["abi"],
            "read(descriptor, buffer, count)",
        )
        self.assertFalse(proposed_loader["file_api"]["stat"]["loader_use"])
        self.assertEqual(
            proposed_loader["lifecycle_hook"]["warning_writer_literal"],
            "0x089d9acc",
        )
        self.assertEqual(
            proposed_loader["lifecycle_hook"]["wrapper_address"],
            "0x082d96c0",
        )
        self.assertIn(
            "generation committed last",
            proposed_loader["publication"]["storage_model"],
        )
        self.assertEqual(
            proposed_loader["publication"]["fixed_runtime_layout"],
            {
                "base_address": "0x0eccd510",
                "end_address_exclusive": "0x0ecce510",
                "descriptor_slot_addresses": [
                    "0x0eccd610",
                    "0x0eccd8d8",
                ],
                "descriptor_slot_size_bytes": 712,
                "evidence": "refs/app-mfd-ram-layout-evidence.json",
                "reservation_fixture_sha256": (
                    "7eeba586335c402d6969698a77292cc346a5ba21c0963d01a981476bed630f40"
                ),
            },
        )
        self.assertIn(
            "MFD worker",
            proposed_loader["publication"]["reader_rule"],
        )
        self.assertEqual(
            proposed_loader["file_api"]["read"]["zero_result_eof_consumer"],
            "0x0933d1c0",
        )
        self.assertIn(
            "directly establishes",
            proposed_loader["file_api"]["read"]["loader_interpretation"],
        )

    def test_checked_evidence_transport_startup_gates(self) -> None:
        report = self.report
        transport = report["transport_contract"]
        candidate = transport["candidate_pld_usb_adaptation"]
        self.assertEqual(
            candidate["status"],
            "design seam only; no binary patch emitted",
        )
        self.assertEqual(candidate["slot_redirection"]["current_word"], "0xe901")
        self.assertEqual(candidate["slot_redirection"]["candidate_word"], "0xe903")
        self.assertEqual(candidate["slot_redirection"]["candidate_data_volume_slot"], 3)
        self.assertEqual(
            transport["usb_named_boot_stage"]["source_paths"],
            ["/dev1/X2J/BOT/", "/dev1/X2J/SKIN/SPLASH/"],
        )
        gates = transport["usb_named_boot_stage"]["entry_condition_establishment"]
        self.assertEqual(
            [step["id"] for step in gates["startup_call_order"]],
            [
                "secondary_callback_dispatcher",
                "secondary_app_entry",
                "system_init",
                "early_boot_stage_dispatch",
            ],
        )
        self.assertEqual(gates["boot_mode"]["source_register_address"], "0xb80f0022")
        self.assertEqual(gates["boot_mode"]["required_register_bits_set"], [3, 4, 5])
        self.assertFalse(gates["boot_mode"]["established_by_reachable_app_code"])
        probe = gates["system_execution_mode"]["link_probe"]
        self.assertEqual(probe["mask"], "0x1f000000")
        self.assertEqual(probe["match"], "0x08000000")
        self.assertEqual(probe["masked_value"], probe["match"])
        self.assertEqual(probe["selects_mode"], 2)
        self.assertTrue(gates["system_execution_mode"]["automatic_after_restart"])
        predicate = gates["runtime_predicate"]
        self.assertEqual(predicate["sole_consumer_address"], "0x082d71b0")
        self.assertEqual(predicate["reference_pool_addresses"], ["0x082d72b0"])
        self.assertEqual(
            [source["id"] for source in predicate["sources"]],
            ["sram_system_block_flag", "backup_region_zero_word"],
        )
        self.assertEqual(predicate["sources"][0]["field_offset"], "0x00cc")
        self.assertEqual(predicate["sources"][1]["region_address"], "0xa8001000")
        self.assertEqual(predicate["sram_system_block"]["signature"], "v114")
        self.assertEqual(predicate["sram_system_block"]["resource_id"], 0x48)
        self.assertEqual(
            predicate["sram_system_block"]["resource_requesters"],
            ["0x082bdfb4", "0x082c102c"],
        )
        self.assertEqual(predicate["backup_region_table"]["window_bytes"], 128)
        self.assertTrue(
            predicate["backup_region_table"]["generic_accessors"][
                "rejects_predicate_key"
            ]
        )
        self.assertFalse(predicate["established_by_reachable_app_code"])
        self.assertEqual(
            [writer["id"] for writer in gates["unreferenced_state_writers"]],
            ["boot_mode_setter", "boot_stage_predicate_setter"],
        )
        for writer in gates["unreferenced_state_writers"]:
            self.assertFalse(writer["reachable_in_image"])
            self.assertEqual(writer["literal_pool_reference_count"], 0)
            self.assertEqual(writer["pc_relative_branch_site_count"], 0)
        self.assertEqual(
            transport["development_transport_matrix"][3]["id"],
            "stock_usb_full_package",
        )
        self.assertFalse(
            transport["development_transport_matrix"][3]["available_in_stock_app"]
        )
        self.assertTrue(
            report["checksum_contract"]["complete_file_observations"]["APP.BIN"][
                "valid_as_complete_descriptor_region"
            ]
        )
        self.assertTrue(
            report["checksum_contract"]["complete_file_observations"]["DSP.BIN"][
                "valid_as_complete_descriptor_region"
            ]
        )


if __name__ == "__main__":
    unittest.main()

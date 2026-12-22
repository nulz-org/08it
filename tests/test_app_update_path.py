from __future__ import annotations

import struct
import unittest

from tools.app_image import AddressMap, AppImageError
from tools.app_update_path import (
    DRIVE_INFO_RECOGNITION_STATUS_NAMES,
    DVD_MECHANISM_EVENT_COUNT,
    DVD_MECHANISM_TRANSITION_STATE_COUNT,
    ZZATTRIB_SAFE_MARKER,
    DeviceTransitionSpec,
    LiteralSpec,
    RegionSpec,
    StringSpec,
    TaskSpec,
    U32TableSpec,
    app_release_decision,
    boot_loading_mode,
    compare_app_version_text,
    data_volume_slot_name,
    decode_boot_mode,
    drive_info_change_mask_statuses,
    drive_info_recognition_status_name,
    dvd_mechanism_handler_occurrences,
    end_around_word_sum,
    family_logical_path,
    language_versions_compatible,
    loading_journal_status_offset,
    pld_app_dsp_xtp_missing_result,
    pld_big_endian_end_around_sum,
    pld_component_missing_action,
    pld_component_missing_result,
    pld_component_result_action,
    pld_component_selected_modes,
    pld_container_observation,
    pld_expanded_state_ids,
    pld_load_mode_for_sys_load_mode,
    pld_logical_path,
    pld_object_backend_index,
    pld_trailing_checksum_observation,
    pldck_device_to_object,
    sh4_physical_address,
    simulate_staged_file_transitions,
    sort_app_version_texts_newest_first,
    stock_usb_media_eligible,
    sys_ctrl_event_index,
    sys_load_completion_media_action,
    sys_load_event_index,
    sys_load_loading_complete_action,
    sys_load_loading_result_action,
    sys_load_loading_result_eject_action,
    sys_load_normal_media_action,
    sys_load_recovery_class,
    sys_load_safe_backup_next_state,
    sys_load_upload_complete_action,
    sys_load_zzattrib_stored_value,
    system_ctrl_power_handler_address,
    system_power_reboot_path,
    trailing_checksum_observation,
    verify_device_transition,
    verify_literal,
    verify_region,
    verify_string,
    verify_task,
    verify_u32_table,
    zzattrib_candidate_order_action,
)


class AppUpdatePathTests(unittest.TestCase):
    def test_language_match_uses_app_asterisks_as_wildcards(self) -> None:
        self.assertTrue(language_versions_compatible(b"00000.**", b"00000.23"))
        self.assertTrue(language_versions_compatible(b"00000.**", b"00000.99"))
        self.assertFalse(language_versions_compatible(b"00000.**", b"10000.23"))
        self.assertFalse(language_versions_compatible(b"00000.2*", b"00000.31"))

    def test_language_match_requires_exact_width(self) -> None:
        with self.assertRaisesRegex(AppImageError, "exactly 8 bytes"):
            language_versions_compatible(b"short", b"00000.23")

    def test_boot_loading_mode_compares_exact_family_prefix(self) -> None:
        self.assertEqual(boot_loading_mode(b"X2J", b"X2J"), 0)
        self.assertEqual(boot_loading_mode(b"X2J", b"X2E"), 2)
        with self.assertRaisesRegex(AppImageError, "exactly 3 bytes"):
            boot_loading_mode(b"X2J", b"X2")

    def test_pld_expanded_component_sequences(self) -> None:
        self.assertEqual(
            pld_expanded_state_ids(0),
            (3, 5, 6, 7, *range(10, 24), 24, 25),
        )
        self.assertEqual(
            pld_expanded_state_ids(2),
            (3, *range(10, 24), 5, 6, 7, 24, 25),
        )
        self.assertEqual(pld_expanded_state_ids(4), (13, 22))
        self.assertEqual(pld_expanded_state_ids(5), (8,))
        with self.assertRaisesRegex(AppImageError, "unsupported PLD sequence mode"):
            pld_expanded_state_ids(6)

    def test_pld_app_dsp_xtp_missing_source_policy(self) -> None:
        self.assertEqual(pld_app_dsp_xtp_missing_result(6), 1)
        self.assertEqual(pld_app_dsp_xtp_missing_result(7), 8)
        self.assertEqual(pld_app_dsp_xtp_missing_result(8), 8)
        self.assertEqual(pld_component_result_action(0, 0), "ok")
        self.assertEqual(pld_component_result_action(0, 1), "error")
        self.assertEqual(pld_component_result_action(0, 8), "skip")
        self.assertEqual(pld_component_result_action(5, 8), "error")
        with self.assertRaisesRegex(AppImageError, "unsupported staged component"):
            pld_app_dsp_xtp_missing_result(9)
        with self.assertRaisesRegex(AppImageError, "unsupported PLD load mode"):
            pld_component_result_action(7, 0)

    def test_pld_classified_missing_source_policies(self) -> None:
        for component_id in (2, 3, 4, 5, 7, 8, *range(9, 18), 19, 21):
            self.assertEqual(pld_component_missing_result(component_id), 8)
        self.assertEqual(pld_component_missing_result(6), 1)
        self.assertEqual(pld_component_selected_modes(2), (0, 2))
        self.assertEqual(pld_component_selected_modes(3), (0, 2, 3))
        self.assertEqual(pld_component_selected_modes(5), (5,))
        self.assertEqual(pld_component_selected_modes(9), (0, 1, 2, 3, 4))
        self.assertEqual(pld_component_selected_modes(10), (0, 1, 2, 3))
        self.assertEqual(pld_component_selected_modes(17), (0, 1, 2, 3))
        self.assertEqual(pld_component_selected_modes(19), (0, 2))
        self.assertEqual(pld_component_missing_action(2, 0), "skip")
        self.assertEqual(pld_component_missing_action(3, 3), "skip")
        self.assertEqual(pld_component_missing_action(5, 5), "error")
        self.assertEqual(pld_component_missing_action(6, 2), "error")
        with self.assertRaisesRegex(AppImageError, "unclassified PLD component"):
            pld_component_missing_result(18)
        with self.assertRaisesRegex(AppImageError, "is not selected"):
            pld_component_missing_action(2, 3)
        with self.assertRaisesRegex(AppImageError, "unknown PLD component"):
            pld_component_selected_modes(22)

    def test_loading_journal_component_offsets(self) -> None:
        self.assertEqual(loading_journal_status_offset(6), 0x10)
        self.assertEqual(loading_journal_status_offset(7), 0x20)
        self.assertEqual(loading_journal_status_offset(8), 0x28)
        self.assertEqual(loading_journal_status_offset(0x15), 0x24)
        self.assertEqual(loading_journal_status_offset(4), 0x1C)
        self.assertEqual(loading_journal_status_offset(5), 0x1C)
        with self.assertRaisesRegex(AppImageError, "unsupported loading-journal"):
            loading_journal_status_offset(0x16)

    def test_staged_file_interruption_model(self) -> None:
        states = simulate_staged_file_transitions()
        self.assertEqual(len(states), 9)
        self.assertEqual(
            states[3]["files"],
            {"active": "installed", "backup": "candidate"},
        )
        self.assertEqual(
            states[4]["files"],
            {"backup": "candidate", "temporary": "installed"},
        )
        self.assertFalse(states[4]["active_present"])
        self.assertEqual(
            states[-1]["files"],
            {"active": "candidate", "backup": "candidate"},
        )
        self.assertFalse(states[-1]["installed_version_present"])

    def test_system_load_event_mapping(self) -> None:
        self.assertEqual(sys_load_event_index(0x007D, 1), 7)
        self.assertEqual(sys_load_event_index(0x007D, 6), 13)
        self.assertEqual(sys_load_event_index(0x00A0, 0x14), 16)
        self.assertEqual(sys_load_event_index(0x00CD, 0), 8)
        self.assertIsNone(sys_load_event_index(0x007D, 9))
        self.assertIsNone(sys_load_event_index(0x00A0, 0x13))
        self.assertIsNone(sys_load_event_index(0xFFFF, 0))

    def test_dvd_mechanism_handler_occurrence_scan(self) -> None:
        matrix = bytearray(
            DVD_MECHANISM_TRANSITION_STATE_COUNT * DVD_MECHANISM_EVENT_COUNT
        )
        matrix[1 * DVD_MECHANISM_EVENT_COUNT + 14] = 0x0B
        matrix[35 * DVD_MECHANISM_EVENT_COUNT + 14] = 0x0B
        matrix[32 * DVD_MECHANISM_EVENT_COUNT + 3] = 0x2D
        self.assertEqual(
            dvd_mechanism_handler_occurrences(bytes(matrix), 0x0B),
            [(1, 14), (35, 14)],
        )
        self.assertEqual(
            dvd_mechanism_handler_occurrences(bytes(matrix), 0x2D),
            [(32, 3)],
        )
        with self.assertRaisesRegex(AppImageError, "exactly"):
            dvd_mechanism_handler_occurrences(bytes(matrix[:-1]), 0x0B)
        with self.assertRaisesRegex(AppImageError, "invalid"):
            dvd_mechanism_handler_occurrences(bytes(matrix), 0x100)

    def test_drive_info_recognition_status_semantics(self) -> None:
        self.assertEqual(
            drive_info_change_mask_statuses(0x36),
            [
                (0x02, "RECOGCOMP"),
                (0x04, "EJECTWAY"),
                (0x10, "NODISC"),
                (0x20, "LOADINGWAY"),
            ],
        )
        self.assertEqual(
            drive_info_recognition_status_name(0x10),
            DRIVE_INFO_RECOGNITION_STATUS_NAMES[0x10],
        )
        self.assertEqual(drive_info_recognition_status_name(0x20), "LOADINGWAY")
        self.assertIsNone(drive_info_recognition_status_name(0x03))
        with self.assertRaises(AppImageError):
            drive_info_change_mask_statuses(0x100)

    def test_system_ctrl_power_event_mapping_and_handler_selection(self) -> None:
        self.assertEqual(sys_ctrl_event_index(0x7595), 1)
        self.assertEqual(sys_ctrl_event_index(0x0091), 2)
        self.assertEqual(sys_ctrl_event_index(0x00A0, 0x0D), 3)
        self.assertEqual(sys_ctrl_event_index(0x00A1, payload_signature=0x10000), 4)
        self.assertEqual(sys_ctrl_event_index(0x00A0, 0x0A), 5)
        self.assertEqual(sys_ctrl_event_index(0x0064), 6)
        self.assertEqual(sys_ctrl_event_index(0x008D), 7)
        self.assertIsNone(sys_ctrl_event_index(0x00A1, payload_signature=0))
        self.assertIsNone(sys_ctrl_event_index(0x00A0, 0x0B))
        self.assertEqual(system_ctrl_power_handler_address(3, 6), 0x082CC124)
        self.assertEqual(system_ctrl_power_handler_address(4, 0), 0x082CC23C)
        self.assertEqual(system_ctrl_power_handler_address(4, 4), 0x082CB870)
        self.assertEqual(system_ctrl_power_handler_address(4, 5), 0x082CB9A4)
        self.assertEqual(system_ctrl_power_handler_address(2, 0), 0x082CBD98)
        self.assertIsNone(system_ctrl_power_handler_address(1, 0))
        self.assertIsNone(system_ctrl_power_handler_address(4, 8))

    def test_system_power_reboot_terminal_paths(self) -> None:
        base = {
            "caller_allowed": True,
            "group1_pending": False,
            "group2_pending": False,
        }
        direct = system_power_reboot_path(
            **base,
            stage3_request_sent=False,
            terminal_event=None,
        )
        self.assertEqual(direct["result"], "direct_finalizer")
        self.assertTrue(direct["finalizer_reached"])

        waiting = system_power_reboot_path(
            **base,
            stage3_request_sent=True,
            terminal_event=None,
        )
        self.assertEqual(waiting["stored_low_state"], 4)
        self.assertFalse(waiting["finalizer_reached"])

        for terminal_event in ("ack", "timeout"):
            completed = system_power_reboot_path(
                **base,
                stage3_request_sent=True,
                terminal_event=terminal_event,
            )
            self.assertEqual(completed["stored_low_state"], 2)
            self.assertTrue(completed["finalizer_reached"])

        rejected = system_power_reboot_path(
            caller_allowed=False,
            group1_pending=False,
            group2_pending=False,
            stage3_request_sent=False,
            terminal_event=None,
        )
        self.assertEqual(rejected["result"], "rejected")

        pending = system_power_reboot_path(
            caller_allowed=True,
            group1_pending=True,
            group2_pending=False,
            stage3_request_sent=False,
            terminal_event=None,
        )
        self.assertEqual(pending["result"], "precondition_pending")
        self.assertFalse(pending["finalizer_reached"])

        with self.assertRaisesRegex(AppImageError, "unsupported SYS power"):
            system_power_reboot_path(
                **base,
                stage3_request_sent=True,
                terminal_event="other",
            )

    def test_sh4_p2_restart_vector_resolves_to_bot_offset(self) -> None:
        self.assertEqual(sh4_physical_address(0xA0000030), 0x30)
        self.assertEqual(sh4_physical_address(0x80000030), 0x30)
        with self.assertRaisesRegex(AppImageError, "fit in 32 bits"):
            sh4_physical_address(0x1_0000_0000)

    def test_system_load_completion_actions(self) -> None:
        self.assertEqual(
            sys_load_loading_result_action(2),
            "enter_loading_complete",
        )
        self.assertEqual(
            sys_load_loading_result_action(11),
            "notify_requester_and_enter_normal",
        )
        self.assertEqual(
            sys_load_loading_result_eject_action(1, 0x3030, 6),
            "request_disc_eject",
        )
        self.assertEqual(
            sys_load_loading_result_eject_action(1, 0, 6),
            "no_eject",
        )
        self.assertEqual(
            sys_load_loading_result_eject_action(1, 0x3030, 1),
            "no_eject",
        )
        self.assertEqual(
            sys_load_loading_result_eject_action(11, 0x3030, 6),
            "no_eject",
        )
        self.assertEqual(
            sys_load_completion_media_action(6, 0x10),
            "request_system_reboot",
        )
        self.assertEqual(
            sys_load_completion_media_action(6, 0x20),
            "request_disc_eject",
        )
        self.assertEqual(sys_load_completion_media_action(1, 0x10), "stay")
        self.assertEqual(sys_load_completion_media_action(6, 2), "stay")
        self.assertEqual(sys_load_safe_backup_next_state(7, 0), 19)
        self.assertEqual(sys_load_safe_backup_next_state(6, 0), 20)
        self.assertEqual(sys_load_safe_backup_next_state(6, 1), 20)
        self.assertEqual(sys_load_safe_backup_next_state(6, 3), 11)
        self.assertEqual(sys_load_safe_backup_next_state(6, 6), 11)
        self.assertEqual(sys_load_safe_backup_next_state(6, 2), 19)
        self.assertEqual(sys_load_safe_backup_next_state(6, 14), 19)
        self.assertEqual(sys_load_zzattrib_stored_value(3, 0x1234), 0x1234)
        self.assertEqual(sys_load_zzattrib_stored_value(20, 0x1234), 0x3030)
        with self.assertRaises(AppImageError):
            sys_load_zzattrib_stored_value(19, 0)
        with self.assertRaises(AppImageError):
            sys_load_zzattrib_stored_value(3, 0x10000)
        for event_index in (7, 16):
            self.assertEqual(
                sys_load_loading_complete_action(2, 0, event_index),
                "request_system_reboot",
            )
            self.assertEqual(
                sys_load_loading_complete_action(2, 1, event_index),
                "stay",
            )
            self.assertEqual(
                sys_load_loading_complete_action(6, 0, event_index),
                "enter_upload_complete_wait",
            )
            self.assertEqual(
                sys_load_loading_complete_action(1, 0, event_index),
                "stay",
            )
        self.assertEqual(
            sys_load_loading_complete_action(2, 0, 8),
            "not_handled",
        )
        self.assertEqual(
            sys_load_upload_complete_action(13),
            "request_system_reboot",
        )
        self.assertEqual(sys_load_upload_complete_action(7), "not_handled")

    def test_operator_program_disc_mode_binding(self) -> None:
        self.assertEqual(
            sys_load_normal_media_action(2, 1),
            "select_dvd_and_enter_file_reading",
        )
        self.assertEqual(sys_load_normal_media_action(3, 1), "stay")
        self.assertEqual(sys_load_normal_media_action(2, 0), "stay")
        self.assertEqual(pld_load_mode_for_sys_load_mode(0), 0)
        self.assertEqual(pld_load_mode_for_sys_load_mode(1), 0)
        self.assertEqual(pld_load_mode_for_sys_load_mode(2), 1)
        self.assertEqual(pld_load_mode_for_sys_load_mode(3), 3)
        self.assertEqual(pld_load_mode_for_sys_load_mode(4), 4)
        self.assertEqual(pld_load_mode_for_sys_load_mode(11), 5)
        for mode in (5, 6, 7, 8, 9, 10, 12, 13, 99):
            self.assertEqual(pld_load_mode_for_sys_load_mode(mode), 6)

    def test_zzattrib_candidate_order_behavior(self) -> None:
        self.assertEqual(
            zzattrib_candidate_order_action(0, 3),
            "sort_ver_text_descending",
        )
        self.assertEqual(
            zzattrib_candidate_order_action(1, 3),
            "sort_ver_text_descending",
        )
        for value in (2, ZZATTRIB_SAFE_MARKER, 0xFFFF):
            self.assertEqual(
                zzattrib_candidate_order_action(value, 3),
                "preserve_directory_scan_order",
            )
        self.assertEqual(zzattrib_candidate_order_action(0, 0), "no_candidates")
        with self.assertRaisesRegex(AppImageError, "fit in 16 bits"):
            zzattrib_candidate_order_action(0x10000, 1)
        with self.assertRaisesRegex(AppImageError, "must not be negative"):
            zzattrib_candidate_order_action(0, -1)

    def test_recovery_classifier_is_distinct_from_operator_entry(self) -> None:
        self.assertEqual(
            sys_load_recovery_class(
                loading_journal_open=True,
                dvd_mechanism_directory_open=True,
                boot_image_open=False,
                ecu_directory_open=False,
            ),
            1,
        )
        self.assertEqual(
            sys_load_recovery_class(
                loading_journal_open=True,
                dvd_mechanism_directory_open=False,
                boot_image_open=True,
                ecu_directory_open=True,
            ),
            2,
        )
        self.assertEqual(
            sys_load_recovery_class(
                loading_journal_open=False,
                dvd_mechanism_directory_open=False,
                boot_image_open=True,
                ecu_directory_open=False,
            ),
            3,
        )
        self.assertEqual(
            sys_load_recovery_class(
                loading_journal_open=False,
                dvd_mechanism_directory_open=False,
                boot_image_open=False,
                ecu_directory_open=True,
            ),
            3,
        )
        self.assertEqual(
            sys_load_recovery_class(
                loading_journal_open=False,
                dvd_mechanism_directory_open=False,
                boot_image_open=False,
                ecu_directory_open=False,
            ),
            0,
        )

    def test_app_release_comparison_and_decision_classes(self) -> None:
        installed = b"X2J92044"
        self.assertEqual(compare_app_version_text(b"X2J92045", installed), 1)
        self.assertEqual(compare_app_version_text(b"X2J92043", installed), -1)
        self.assertEqual(compare_app_version_text(installed, installed), 0)
        self.assertEqual(compare_app_version_text(b"X2J92*45", installed), 1)
        self.assertEqual(app_release_decision(b"X2J92045", installed), 0)
        self.assertEqual(app_release_decision(b"X2J92043", installed), 1)
        self.assertEqual(app_release_decision(installed, installed), 2)

    def test_app_release_comparison_rejects_oversize_text(self) -> None:
        with self.assertRaisesRegex(AppImageError, "fit within 64 bytes"):
            compare_app_version_text(b"A" * 65, b"X2J92044")

    def test_app_directory_records_sort_by_version_descending(self) -> None:
        values = [b"X2J92043", b"X2J92045", b"X2J92044"]
        self.assertEqual(
            sort_app_version_texts_newest_first(values),
            [b"X2J92045", b"X2J92044", b"X2J92043"],
        )

    def test_end_around_sum_preserves_carry(self) -> None:
        data = struct.pack("<II", 0xFFFFFFFF, 1)
        self.assertEqual(end_around_word_sum(data), 1)
        with self.assertRaisesRegex(AppImageError, "divisible by four"):
            end_around_word_sum(b"abc")

    def test_trailing_checksum_contract(self) -> None:
        valid = struct.pack("<III", 0xFFFFFFFF, 1, 0xFFFFFFFF)
        record = trailing_checksum_observation(valid)
        self.assertEqual(record["prefix_end_around_sum"], "0x00000001")
        self.assertTrue(record["valid_as_complete_descriptor_region"])

        invalid = valid[:-4] + struct.pack("<I", 0)
        self.assertFalse(
            trailing_checksum_observation(invalid)[
                "valid_as_complete_descriptor_region"
            ]
        )

    def test_pld_big_endian_checksum_contract(self) -> None:
        data = struct.pack(">II", 0xFFFFFFFF, 1)
        self.assertEqual(pld_big_endian_end_around_sum(data), 1)
        valid = data + struct.pack(">I", 0xFFFFFFFF)
        observation = pld_trailing_checksum_observation(valid)
        self.assertEqual(observation["prefix_end_around_sum"], "0x00000001")
        self.assertEqual(observation["stored_trailing_word"], "0xffffffff")
        self.assertTrue(observation["valid"])
        with self.assertRaisesRegex(AppImageError, "divisible by four"):
            pld_big_endian_end_around_sum(b"abc")

    def test_pld_container_layout_observation(self) -> None:
        container = bytearray(0x78)
        container[:3] = b"19\x00"
        struct.pack_into("<I", container, 0x40, 1)
        struct.pack_into("<II", container, 0x50, 0x70, 4)
        struct.pack_into(">I", container, 0x70, 0x01020304)
        prefix_sum = pld_big_endian_end_around_sum(bytes(container[:-4]))
        struct.pack_into(">I", container, 0x74, (-prefix_sum) & 0xFFFFFFFF)

        observation = pld_container_observation(bytes(container))
        self.assertEqual(observation["version_field"]["ascii_before_nul"], "19")
        self.assertEqual(observation["segment_count"], 1)
        self.assertEqual(observation["declared_payload_size_bytes"], 4)
        self.assertTrue(observation["all_segments_within_file_before_checksum"])
        self.assertTrue(observation["checksum"]["valid"])

        struct.pack_into("<I", container, 0x40, 0)
        with self.assertRaisesRegex(AppImageError, "outside 1..128"):
            pld_container_observation(bytes(container))

    def test_pld_logical_path_selector_contract(self) -> None:
        self.assertEqual(family_logical_path("X2E", ()), "/X2E")
        self.assertEqual(family_logical_path("X2E", ("APP",)), "/X2E/APP")
        self.assertEqual(
            pld_logical_path(0x19, "X2J"),
            "/X2J/ECU_UP/DTV/PROG",
        )
        with self.assertRaisesRegex(AppImageError, "unknown PLD path selector"):
            pld_logical_path(0x10, "X2J")
        with self.assertRaisesRegex(AppImageError, "invalid PLD family"):
            pld_logical_path(0x19, "X2-J")

    def test_transport_device_mappings(self) -> None:
        self.assertEqual(pldck_device_to_object(1), 6)
        self.assertEqual(pldck_device_to_object(2), 5)
        self.assertIsNone(pldck_device_to_object(3))
        self.assertEqual(pld_object_backend_index(6), 0)
        self.assertEqual(pld_object_backend_index(5), 1)
        self.assertEqual(pld_object_backend_index(1), 2)
        self.assertIsNone(pld_object_backend_index(7))
        self.assertEqual(data_volume_slot_name(0), "DVD")
        self.assertEqual(data_volume_slot_name(1), "legacy CF")
        self.assertEqual(data_volume_slot_name(2), "HDD")
        self.assertEqual(data_volume_slot_name(3), "USB")
        self.assertIsNone(data_volume_slot_name(4))

    def test_stock_usb_media_eligibility(self) -> None:
        self.assertTrue(stock_usb_media_eligible(2, 8))
        self.assertTrue(stock_usb_media_eligible(2, 9))
        self.assertTrue(stock_usb_media_eligible(6, 8))
        self.assertFalse(stock_usb_media_eligible(1, 8))
        self.assertFalse(stock_usb_media_eligible(2, 10))

    def test_verifies_u32_state_table(self) -> None:
        data = struct.pack("<IIII", 0, 1, 2, 0x10)
        mapping = AddressMap(0x1000, len(data))
        spec = U32TableSpec("recognition", 0x1000, (0, 1, 2, 0x10))

        record = verify_u32_table(data, mapping, spec)
        self.assertEqual(
            record["values"],
            ["0x00000000", "0x00000001", "0x00000002", "0x00000010"],
        )

        with self.assertRaisesRegex(AppImageError, "table mismatch"):
            verify_u32_table(
                data,
                mapping,
                U32TableSpec("changed", 0x1000, (0, 1, 3, 0x10)),
            )

    def test_boot_mode_decode_matches_masked_register_table(self) -> None:
        self.assertEqual(
            decode_boot_mode(0xFFFF),
            {"raw_word": 0xFFFF, "masked_value": 0, "mode": 1, "code": 0x10},
        )
        self.assertEqual(decode_boot_mode(0xFFD7)["mode"], 6)
        with self.assertRaisesRegex(AppImageError, "fit in 16 bits"):
            decode_boot_mode(0x10000)

    def test_verifies_exact_string_position(self) -> None:
        data = b"\x00name\x00"
        mapping = AddressMap(0x1000, len(data))
        spec = StringSpec("name", "test", 1, "name")
        record = verify_string(data, mapping, spec)
        self.assertEqual(record["address"], "0x00001001")

        with self.assertRaisesRegex(AppImageError, "string mismatch"):
            verify_string(b"\x00changed\x00", AddressMap(0x1000, 9), spec)

    def test_verifies_exact_metadata_literal(self) -> None:
        data = b"\x2d" + struct.pack("<HI", 0x01BF, 0x0A682618)
        mapping = AddressMap(0x1000, len(data))

        byte_record = verify_literal(
            data,
            mapping,
            LiteralSpec("byte", 0x1000, 1, 0x2D),
        )
        word_record = verify_literal(
            data,
            mapping,
            LiteralSpec("word", 0x1001, 2, 0x01BF),
        )
        long_record = verify_literal(
            data,
            mapping,
            LiteralSpec("long", 0x1003, 4, 0x0A682618),
        )
        self.assertEqual(byte_record["value"], "0x2d")
        self.assertEqual(word_record["value"], "0x01bf")
        self.assertEqual(long_record["value"], "0x0a682618")

        with self.assertRaisesRegex(AppImageError, "literal mismatch"):
            verify_literal(
                data,
                mapping,
                LiteralSpec("changed", 0x1001, 2, 0x01BE),
            )

    def test_verifies_device_transition_call_target_and_selectors(self) -> None:
        data = bytearray(b"\x00" * 0x20)
        mapping = AddressMap(0x1000, len(data))
        spec = DeviceTransitionSpec(
            "synthetic",
            0x1000,
            0x1004,
            0x12345678,
            5,
            (0x1010,),
        )
        struct.pack_into("<H", data, 0x00, 0x410B)
        struct.pack_into("<I", data, 0x04, 0x12345678)
        struct.pack_into("<H", data, 0x10, 0xE405)

        record = verify_device_transition(bytes(data), mapping, spec)
        self.assertEqual(record["selected_device"], 5)
        self.assertEqual(record["target_address"], "0x12345678")

        struct.pack_into("<H", data, 0x10, 0xE406)
        with self.assertRaisesRegex(AppImageError, "device selector mismatch"):
            verify_device_transition(bytes(data), mapping, spec)

    def test_verifies_task_record_and_name(self) -> None:
        data = bytearray(b"\x00" * 0x100)
        mapping = AddressMap(0x1000, len(data))
        spec = TaskSpec("TASK", 0x10, 0x1080, 0x2000, 0x1040)
        struct.pack_into("<III", data, 0x10, 0x1080, 0x2000, 0x1040)
        data[0x80:0x85] = b"TASK\x00"

        record = verify_task(bytes(data), mapping, spec)
        self.assertEqual(record["entry_file_offset"], "0x00000040")

        struct.pack_into("<I", data, 0x18, 0x1042)
        with self.assertRaisesRegex(AppImageError, "task record mismatch"):
            verify_task(bytes(data), mapping, spec)

    def test_rejects_changed_region_bytes(self) -> None:
        data = b"abcd"
        mapping = AddressMap(0x1000, len(data))
        spec = RegionSpec("test", 0x1000, 4, "0" * 64)
        with self.assertRaisesRegex(AppImageError, "region mismatch"):
            verify_region(data, mapping, spec)


if __name__ == "__main__":
    unittest.main()

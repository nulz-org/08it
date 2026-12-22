"""Contract verifier for operator program-load and SAFE recovery flows."""

from __future__ import annotations

from typing import Any

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
)

from .constants import (
    APP_PACKAGE_PATH,
    LOADING_JOURNAL_PATH,
    ZZATTRIB_PATH,
)
from .models_state import (
    pld_load_mode_for_sys_load_mode,
    sys_load_event_index,
    sys_load_normal_media_action,
    sys_load_recovery_class,
    sys_load_safe_backup_next_state,
    sys_load_zzattrib_stored_value,
    zzattrib_candidate_order_action,
)
from .primitives import (
    verify_literal,
    verify_u32_table,
    verify_u32_word_occurrences,
)
from .tables_sys_load import (
    SYS_LOAD_LOADING_TABLE,
    SYS_LOAD_OPERATOR_LITERALS,
    SYS_LOAD_OPERATOR_REFERENCE_WORDS,
    SYS_LOAD_OPERATOR_TABLES,
    SYS_LOAD_SAFE_TABLES,
)


def _assert_operator_load_invariants() -> None:
    checks = (
        (sys_load_event_index(0x07D0, 1) == 1, "unexpected normal-media event index"),
        (
            sys_load_event_index(0x007D, 0) == 6,
            "unexpected ready-component event index",
        ),
        (
            sys_load_event_index(0x008E, 0) == 9,
            "unexpected backup-complete event index",
        ),
        (
            sys_load_event_index(0x007D, 8) == 15,
            "unexpected preprocess-ack event index",
        ),
        (
            pld_load_mode_for_sys_load_mode(1) == 0,
            "unexpected PLD mode for the operator program-disc route",
        ),
        (
            sys_load_safe_backup_next_state(7, 0) == 19,
            "unexpected SAFE backup state for an absent source",
        ),
        (
            sys_load_safe_backup_next_state(6, 0) == 20,
            "unexpected SAFE backup state for recovery mode 0",
        ),
        (
            sys_load_safe_backup_next_state(6, 3) == 11,
            "unexpected SAFE backup state for load mode 3",
        ),
        (
            sys_load_zzattrib_stored_value(3, 0x1234) == 0x1234,
            "unexpected primary ZZATTRIB stored value",
        ),
        (
            sys_load_zzattrib_stored_value(20, 0x1234) == 0x3030,
            "unexpected SAFE ZZATTRIB stored value",
        ),
        (
            zzattrib_candidate_order_action(0, 1) == "sort_ver_text_descending",
            "unexpected ZZATTRIB zero-value ordering",
        ),
        (
            zzattrib_candidate_order_action(1, 1) == "sort_ver_text_descending",
            "unexpected ZZATTRIB one-value ordering",
        ),
        (
            zzattrib_candidate_order_action(2, 1) == "preserve_directory_scan_order",
            "unexpected ZZATTRIB non-sort ordering",
        ),
    )
    for ok, message in checks:
        if not ok:
            raise AppImageError(message)


def _build_recovery_matrix() -> list[dict[str, Any]]:
    recovery_cases = (
        (True, True, False, False, 1),
        (True, False, False, False, 2),
        (False, False, True, False, 3),
        (False, False, False, True, 3),
        (False, False, False, False, 0),
    )
    recovery_matrix = []
    for journal, dvd_mec, boot_image, ecu_directory, expected in recovery_cases:
        actual = sys_load_recovery_class(
            loading_journal_open=journal,
            dvd_mechanism_directory_open=dvd_mec,
            boot_image_open=boot_image,
            ecu_directory_open=ecu_directory,
        )
        if actual != expected:
            raise AppImageError(
                "unexpected SYS_Load recovery class for "
                f"{journal, dvd_mec, boot_image, ecu_directory}: {actual}"
            )
        recovery_matrix.append(
            {
                "loading_journal_open": journal,
                "dvd_mechanism_directory_open": dvd_mec,
                "boot_image_open": boot_image,
                "ecu_directory_open": ecu_directory,
                "result": actual,
            }
        )
    return recovery_matrix


def verify_operator_program_load_contract(
    data: bytes,
    mapping: AddressMap,
    recovery_strings: list[dict[str, Any]],
) -> dict[str, Any]:
    literals = [
        verify_literal(data, mapping, spec) for spec in SYS_LOAD_OPERATOR_LITERALS
    ]
    tables = [
        verify_u32_table(data, mapping, spec)
        for spec in (
            *SYS_LOAD_OPERATOR_TABLES,
            SYS_LOAD_LOADING_TABLE,
            *SYS_LOAD_SAFE_TABLES,
        )
    ]
    word_occurrences = [
        verify_u32_word_occurrences(data, mapping, identifier, value, addresses)
        for identifier, value, addresses in SYS_LOAD_OPERATOR_REFERENCE_WORDS
    ]
    _assert_operator_load_invariants()
    recovery_matrix = _build_recovery_matrix()

    return {
        "entry": {
            "state": 1,
            "state_name": "DSYS_LOAD_FNCSTS_NORMAL",
            "entry_handler_address": hex32(0x082D2344),
            "initialized_sys_load_mode": 1,
            "initialized_source_object": 7,
            "media_event": {
                "message_type": "0x07d0",
                "subtype": "0x01",
                "event_index": sys_load_event_index(0x07D0, 1),
                "handler_address": hex32(0x082D239C),
                "accepted_payload_offset": "0x1c",
                "accepted_payload_value": 2,
                "required_validator_result": 1,
                "action": sys_load_normal_media_action(2, 1),
            },
            "selected_source_object": 6,
            "selected_source_meaning": "DVD",
            "next_state": 3,
            "next_state_name": "DSYS_LOAD_FNCSTS_FILE_READING",
        },
        "candidate_pipeline": [
            {
                "state": 3,
                "name": "DSYS_LOAD_FNCSTS_FILE_READING",
                "entry_handler_address": hex32(0x082D2740),
                "required_paths": [ZZATTRIB_PATH, APP_PACKAGE_PATH],
                "successor": 4,
            },
            {
                "state": 4,
                "name": "DSYS_LOAD_FNCSTS_PRG_SUM_READING",
                "entry_handler_address": hex32(0x082D2988),
                "role": "read the projected candidate checksums",
                "successor": 5,
            },
            {
                "state": 5,
                "name": "DSYS_LOAD_FNCSTS_VOICE_STOP_WAIT",
                "entry_handler_address": hex32(0x082D2ADC),
                "ack_event_index": 2,
                "timeout_event_index": 16,
                "successor": 7,
            },
            {
                "state": 7,
                "name": "DSYS_LOAD_FNCSTS_LOADING_START_WAIT",
                "entry_handler_address": hex32(0x082D2C98),
                "hmi_event": "0x0069",
            },
        ],
        "operator_confirmation": {
            "hmi_handler_address": hex32(0x090C25A0),
            "accepted_action": 4,
            "ready_component_wrapper_address": hex32(0x082D0F7C),
            "message_type": "0x007d",
            "subtype": "0x00",
            "event_index": sys_load_event_index(0x007D, 0),
            "state_handler_address": hex32(0x082D2E54),
            "record_count_condition": "greater than zero",
            "next_state": 8,
            "next_state_name": "DSYS_LOAD_FNCSTS_BKUP_WAIT",
        },
        "backup_and_preprocess": {
            "backup": {
                "entry_handler_address": hex32(0x082D2EB4),
                "request_destination": "SYS_ctrl",
                "request_type": "0x008c",
                "response_type": "0x008e",
                "response_event_index": sys_load_event_index(0x008E, 0),
                "response_handler_address": hex32(0x082D2F50),
                "next_state": 11,
            },
            "preprocess": {
                "entry_handler_address": hex32(0x082D31AC),
                "notification_type": "0x00a8",
                "maximum_registered_tasks": 4,
                "timeout_ms": 10000,
                "ack_event_index": sys_load_event_index(0x007D, 8),
                "ack_handler_address": hex32(0x082D325C),
                "timeout_event_index": 16,
                "timeout_handler_address": hex32(0x082D32EC),
                "convergence": "enter state 12 after all acknowledgements or timeout",
            },
        },
        "pld_request": {
            "state": 12,
            "state_name": "DSYS_LOAD_FNCSTS_LOADING",
            "entry_handler_address": hex32(0x082D3358),
            "destination": "PLD_Mgr",
            "message_type": "0x00c8",
            "message_builder_address": hex32(0x082D15F8),
            "message_fields": [
                {"offset": "0x0c", "value": "SYS_Load mode"},
                {"offset": "0x10", "value": "source object"},
                {"offset": "0x14", "value": "source path pointer"},
                {"offset": "0x18", "value": "selected candidate record pointer"},
                {"offset": "0x1c", "value": "four-byte auxiliary selector"},
            ],
            "operator_values": {
                "sys_load_mode": 1,
                "source_object": 6,
                "source_meaning": "DVD",
                "source_path": "/ZZPROG/X2J",
            },
            "pld_handler_address": hex32(0x082DE8D0),
            "pld_mode_map": [
                {
                    "sys_load_modes": [0, 1],
                    "pld_load_mode": pld_load_mode_for_sys_load_mode(1),
                },
                {"sys_load_modes": [2], "pld_load_mode": 1},
                {"sys_load_modes": [3], "pld_load_mode": 3},
                {"sys_load_modes": [4], "pld_load_mode": 4},
                {"sys_load_modes": [11], "pld_load_mode": 5},
                {"sys_load_modes": "all other values", "pld_load_mode": 6},
            ],
            "bound_operator_pld_load_mode": pld_load_mode_for_sys_load_mode(1),
        },
        "mode_binding": {
            "storage_address": hex32(0x0A6825F4),
            "getter_address": hex32(0x082D18B0),
            "setter_address": hex32(0x082D18C4),
            "normal_route_sys_load_mode": 1,
            "normal_route_pld_load_mode": 0,
            "exact_word_occurrences": word_occurrences,
            "interpretation": (
                "The normal-state entry writes SYS_Load mode 1. The successful DVD route "
                "does not invoke the source initializer or the recovery-only direct mode-0 "
                "setter before state 12 reads that field. PLD_Mgr maps mode 1 to PLD mode 0."
            ),
        },
        "recovery_separation": {
            "check_sender_address": hex32(0x082C8984),
            "classifier_address": hex32(0x082C8CB4),
            "message_type": "0x00a5",
            "state": 2,
            "state_name": "DSYS_LOAD_FNCSTS_LOAD_MODE_CHECK",
            "state_entry_handler_address": hex32(0x082D242E),
            "result_handler_address": hex32(0x082D2534),
            "paths": [item["text"] for item in recovery_strings]
            + [LOADING_JOURNAL_PATH],
            "classification_matrix": recovery_matrix,
            "result_one_action": {
                "sys_load_mode": 0,
                "next_state": 16,
                "next_state_name": "DSYS_LOAD_FNCSTS_SAFE_VOICE_STOP_WAIT",
            },
            "safe_candidate_pipeline": [
                {
                    "state": 16,
                    "name": "DSYS_LOAD_FNCSTS_SAFE_VOICE_STOP_WAIT",
                    "ack_event_index": 2,
                    "ack_handler_address": hex32(0x082D3AC4),
                    "timeout_event_index": 16,
                    "timeout_handler_address": hex32(0x082D3AE8),
                    "successor": 17,
                },
                {
                    "state": 17,
                    "name": "DSYS_LOAD_FNCSTS_SAFE_LOADING_START_WAIT",
                    "entry_handler_address": hex32(0x082D3B0C),
                    "ack_event_index": 6,
                    "ack_handler_address": hex32(0x082D3B48),
                    "timeout_event_index": 16,
                    "timeout_handler_address": hex32(0x082D3B6C),
                    "successor": 18,
                },
                {
                    "state": 18,
                    "name": "DSYS_LOAD_FNCSTS_SAFE_BKUP_WAIT",
                    "entry_handler_address": hex32(0x082D2EB4),
                    "completion_event_index": 9,
                    "completion_handler_address": hex32(0x082D3B90),
                    "source_absent_successor": sys_load_safe_backup_next_state(7, 0),
                    "mode_0_dvd_successor": sys_load_safe_backup_next_state(6, 0),
                },
                {
                    "state": 19,
                    "name": "DSYS_LOAD_FNCSTS_SAFE_MEDIA_IN_WAIT",
                    "entry_handler_address": hex32(0x082D3BEC),
                    "initialized_source_object": 7,
                    "media_event_index": 1,
                    "media_event_handler_address": hex32(0x082D3C2C),
                    "accepted_payload_value": 2,
                    "selected_source_object": 6,
                    "successor": 20,
                },
                {
                    "state": 20,
                    "name": "DSYS_LOAD_FNCSTS_SAFE_FILE_READING",
                    "entry_handler_address": hex32(0x082D3D08),
                    "attribute_event_index": 5,
                    "attribute_handler_address": hex32(0x082D3E98),
                    "stored_attribute_marker": hex(
                        sys_load_zzattrib_stored_value(20, 0)
                    ),
                    "reads_marker_from_payload": False,
                },
            ],
            "secondary_attribute_interpretation": (
                "The alternate ZZATTRIB handler is selected by state 20 in the SAFE recovery "
                "family. It ignores the payload's first word and stores 0x3030, so that value "
                "is a synthetic recovery-route marker rather than observed package metadata."
            ),
            "interpretation": (
                "SYS_Load mode 0 is selected by the LOADING.DAT recovery classifier and "
                "enters the SAFE state family. It is not the ordinary operator DVD entry, and "
                "its state-20 attribute callback is the recovered source of marker 0x3030."
            ),
        },
        "verified_tables": tables,
        "verified_literals": literals,
        "verified_region_ids": [
            "system_recovery_check_sender",
            "system_recovery_directory_probe",
            "system_recovery_file_probe",
            "system_recovery_classifier",
            "system_load_ready_component",
            "system_load_pld_message_builder",
            "system_load_mode_accessors",
            "system_load_normal_entry",
            "system_load_dvd_media_event",
            "system_load_recovery_check_entry",
            "system_load_recovery_result",
            "package_probe_primary",
            "package_probe_secondary",
            "system_load_voice_stop_entry",
            "system_load_voice_stop_ack",
            "system_load_loading_start_entry",
            "hmi_program_load_confirmation",
            "system_load_ready_component_handler",
            "system_load_backup_request",
            "system_load_backup_complete",
            "system_load_preprocess_entry",
            "system_load_preprocess_ack",
            "system_load_preprocess_timeout",
            "system_load_pld_request",
            "pld_load_request_handler",
            "system_load_safe_voice_stop_ack",
            "system_load_safe_voice_stop_timeout",
            "system_load_safe_loading_start_entry",
            "system_load_safe_loading_start_ack",
            "system_load_safe_loading_start_timeout",
            "system_load_safe_backup_complete",
            "system_load_safe_media_wait_entry",
            "system_load_safe_media_event",
            "package_entry_secondary",
        ],
        "boundary": (
            "The exact owned X2J APP binds the stock operator DVD route to SYS_Load mode 1 "
            "and PLD load mode 0. The restart contract binds the final APP power transition "
            "separately. Target X2J BOT behavior and hardware execution remain unresolved "
            "boundaries."
        ),
    }

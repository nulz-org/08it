"""Task, reboot, SYS_ctrl power, and DVD recognition tables and literals."""

from __future__ import annotations

from .constants import APP_RESTART_VECTOR
from .specs import (
    LiteralSpec,
    TaskSpec,
    U32TableSpec,
)

TASKS = (
    TaskSpec("SYS_prgrd", 0x00210734, 0x093A6A60, 0x0CBFEBBC, 0x082DC908),
    TaskSpec("PLD_Mgr", 0x00210740, 0x093A6A6C, 0x0CBFEBC4, 0x082D9800),
    TaskSpec("PLD_Exe", 0x0021074C, 0x093A6A74, 0x0CBFED14, 0x082EAA58),
)

ROOT_SYSTEM_TASKS = (
    ("SYS_shell", 0x093A6658, 0x082C2100, 0x0CBFE488),
    ("SYS_ctrl", 0x093A6664, 0x082BE05C, 0x0CBFECD8),
)

ROOT_SYSTEM_TASK_LITERALS = (
    LiteralSpec("sys_shell_entry", 0x082118E4, 4, 0x082C2100),
    LiteralSpec("sys_shell_name", 0x082118E8, 4, 0x093A6658),
    LiteralSpec("sys_shell_control", 0x082118EC, 4, 0x0CBFE488),
    LiteralSpec("sys_ctrl_entry", 0x082118F0, 4, 0x082BE05C),
    LiteralSpec("sys_ctrl_name", 0x082118F4, 4, 0x093A6664),
    LiteralSpec("sys_ctrl_control", 0x082118F8, 4, 0x0CBFECD8),
)

SYSTEM_REBOOT_LITERALS = (
    LiteralSpec("system_reboot_send_timeout_ms", 0x082BE142, 2, 0x1388),
    LiteralSpec("system_reboot_marker_address", 0x082BE144, 4, 0xB5FFFF84),
    LiteralSpec("system_reboot_marker_word", 0x082BE148, 4, 0x544F4F42),
    LiteralSpec("system_reboot_optional_hook", 0x082BE14C, 4, 0x0D1B3C38),
    LiteralSpec("system_reboot_task_id_source", 0x082BE154, 4, 0x0936F7E0),
    LiteralSpec("system_reboot_sys_ctrl", 0x082BE158, 4, 0x0CBFECD8),
    LiteralSpec("system_reboot_message_sender", 0x082BE15C, 4, 0x08209D74),
    LiteralSpec("system_reboot_failure_release_handler", 0x082BE160, 4, 0x082BE218),
    LiteralSpec("system_reboot_failure_delay_handler", 0x082BE164, 4, 0x0820C23C),
    LiteralSpec("system_reboot_failure_reset_wrapper", 0x082BE168, 4, 0x0820BD1C),
)

SYSTEM_CTRL_DISPATCH_LITERALS = (
    LiteralSpec("system_ctrl_message_type_0091", 0x082CA29A, 2, 0x0091),
    LiteralSpec("system_ctrl_message_type_00a1", 0x082CA29C, 2, 0x00A1),
    LiteralSpec("system_ctrl_message_type_7595", 0x082CA29E, 2, 0x7595),
    LiteralSpec("system_ctrl_00a1_payload_signature", 0x082CA2A0, 4, 0x00010000),
    LiteralSpec("system_ctrl_dispatch_event_mapper", 0x082CA5A8, 4, 0x082CA21E),
    LiteralSpec("system_ctrl_dispatch_state_storage", 0x082CA5AC, 4, 0x0A6813C8),
    LiteralSpec("system_ctrl_dispatch_low_state_getter", 0x082CA5B0, 4, 0x082C98AC),
    LiteralSpec("system_ctrl_dispatch_high_state_getter", 0x082CA5B4, 4, 0x082C9900),
    LiteralSpec("system_ctrl_dispatch_handler_selector", 0x082CA5B8, 4, 0x082CA164),
    LiteralSpec("system_ctrl_dispatch_transition_handler", 0x082CA5BC, 4, 0x082CA400),
    LiteralSpec("system_ctrl_transition_invalid_state", 0x082CA49C, 4, 0x0000FFFF),
    LiteralSpec("system_ctrl_transition_low_state_getter", 0x082CA4A0, 4, 0x082C98AC),
    LiteralSpec(
        "system_ctrl_transition_previous_state_setter", 0x082CA4A4, 4, 0x082C98EC
    ),
    LiteralSpec("system_ctrl_transition_high_state_getter", 0x082CA4A8, 4, 0x082C9900),
    LiteralSpec("system_ctrl_transition_entry_selector", 0x082CA4AC, 4, 0x082CA164),
    LiteralSpec("system_ctrl_transition_low_state_setter", 0x082CA4C4, 4, 0x082C98C0),
)

SYSTEM_POWER_REBOOT_LITERALS = (
    LiteralSpec("system_power_reboot_handler_table_entry", 0x09627204, 4, 0x082CC124),
    LiteralSpec("system_power_reboot_caller_validator", 0x082CC1A4, 4, 0x082CB0F8),
    LiteralSpec("system_power_reboot_release_handler", 0x082CC1B0, 4, 0x082BE218),
    LiteralSpec("system_power_reboot_release_mask", 0x082CC1B4, 4, 0x00300000),
    LiteralSpec("system_power_reboot_request_handler", 0x082CC1B8, 4, 0x082C9C1C),
    LiteralSpec("system_power_reboot_deadline_setter", 0x082CC1BC, 4, 0x082CA9A0),
    LiteralSpec("system_power_reboot_deadline_ticks", 0x082CC1C0, 4, 0x00013880),
    LiteralSpec("system_power_reboot_fallback", 0x082CC1C4, 4, 0x082CA880),
)

SYSTEM_POWER_COMPLETION_LITERALS = (
    LiteralSpec("system_power_ack_tracker", 0x082CB970, 4, 0x082C998C),
    LiteralSpec("system_power_ack_stage_getter", 0x082CB974, 4, 0x082CAFD8),
    LiteralSpec("system_power_ack_group1_pending", 0x082CB978, 4, 0x082C9D00),
    LiteralSpec("system_power_ack_group1_transition", 0x082CB97C, 4, 0x082C9F90),
    LiteralSpec("system_power_ack_group2_pending", 0x082CB988, 4, 0x082C9D4C),
    LiteralSpec("system_power_ack_group2_transition", 0x082CB98C, 4, 0x082CA05C),
    LiteralSpec("system_power_ack_group3_pending", 0x082CB994, 4, 0x082C9D98),
    LiteralSpec("system_power_ack_group3_transition", 0x082CB998, 4, 0x082CA0F4),
    LiteralSpec("system_power_ack_state_change_result", 0x082CB9A0, 4, 0x082CB0E6),
    LiteralSpec("system_power_timeout_group3_pending", 0x082CBA30, 4, 0x082C9D98),
    LiteralSpec("system_power_timeout_group3_cleanup", 0x082CBA34, 4, 0x082C96E8),
    LiteralSpec("system_power_timeout_group3_transition", 0x082CBA38, 4, 0x082CA0F4),
    LiteralSpec("system_power_timeout_release_handler", 0x082CBA3C, 4, 0x082BE218),
    LiteralSpec("system_power_timeout_release_mask", 0x082CBA40, 4, 0x00700000),
    LiteralSpec("system_power_timeout_state_change_result", 0x082CBA44, 4, 0x082CB0E6),
    LiteralSpec(
        "system_power_stage3_completion_hold_getter", 0x082CA120, 4, 0x082BE310
    ),
    LiteralSpec(
        "system_power_stage3_completion_release_mask", 0x082CA124, 4, 0x00400000
    ),
    LiteralSpec(
        "system_power_stage3_completion_release_handler", 0x082CA128, 4, 0x082BE218
    ),
    LiteralSpec("system_power_shutdown_entry_release_mask", 0x082CC2BE, 2, 0x0100),
    LiteralSpec("system_power_shutdown_entry_hold_getter", 0x082CC2C0, 4, 0x082BE310),
    LiteralSpec(
        "system_power_shutdown_entry_release_handler", 0x082CC2C4, 4, 0x082BE218
    ),
    LiteralSpec(
        "system_power_shutdown_entry_previous_state_getter", 0x082CC2C8, 4, 0x082C98D4
    ),
    LiteralSpec("system_power_shutdown_entry_sequence", 0x082CC2CC, 4, 0x082C9DE4),
    LiteralSpec(
        "system_power_shutdown_entry_group1_pending", 0x082CC2D0, 4, 0x082C9D00
    ),
    LiteralSpec(
        "system_power_shutdown_entry_group2_pending", 0x082CC2D4, 4, 0x082C9D4C
    ),
    LiteralSpec(
        "system_power_shutdown_entry_group3_pending", 0x082CC2D8, 4, 0x082C9D98
    ),
    LiteralSpec(
        "system_power_shutdown_entry_release_all_mask", 0x082CC2DC, 4, 0x00700000
    ),
    LiteralSpec("system_power_shutdown_entry_finalizer", 0x082CC2E0, 4, 0x082CA880),
    LiteralSpec("system_power_restart_entry_release_mask", 0x082CBDD8, 2, 0x0100),
    LiteralSpec("system_power_restart_entry_deadline_ticks", 0x082CBDDA, 2, 0x4E20),
    LiteralSpec("system_power_restart_entry_hold_getter", 0x082CBDDC, 4, 0x082BE310),
    LiteralSpec(
        "system_power_restart_entry_release_handler", 0x082CBDE0, 4, 0x082BE218
    ),
    LiteralSpec(
        "system_power_restart_entry_deadline_setter", 0x082CBDE4, 4, 0x082CA9A0
    ),
    LiteralSpec(
        "system_power_restart_entry_previous_state_getter", 0x082CBDE8, 4, 0x082C98D4
    ),
    LiteralSpec("system_power_restart_entry_finalizer", 0x082CBDEC, 4, 0x082CA880),
    LiteralSpec("system_power_finalizer_release_handler", 0x082CA8A0, 4, 0x082BE218),
    LiteralSpec("system_power_finalizer_delay_handler", 0x082CA8A4, 4, 0x0820C23C),
    LiteralSpec("system_power_finalizer_reset_wrapper", 0x082CA8A8, 4, 0x0820BD1C),
)

SYSTEM_LOW_LEVEL_RESET_LITERALS = (
    LiteralSpec("system_reset_wrapper_optional_callback", 0x0820BD3C, 4, 0x0CBFEAD4),
    LiteralSpec("system_reset_wrapper_low_level_reset", 0x0820BD40, 4, 0x080037A0),
    LiteralSpec("system_low_level_optional_callback_owner", 0x080037FC, 4, 0x0A1CD2B8),
    LiteralSpec("system_low_level_restart_vector", 0x08003800, 4, APP_RESTART_VECTOR),
    LiteralSpec("system_low_level_prepare_wrapper", 0x08003818, 4, 0x080047E0),
    LiteralSpec("system_reset_prepare_p2_alias", 0x080047F8, 4, 0xA0000000),
    LiteralSpec("system_reset_prepare_body", 0x080047FC, 4, 0x080047A0),
    LiteralSpec("system_reset_prepare_register_count", 0x080047C8, 2, 0x0400),
    LiteralSpec("system_reset_prepare_register_base", 0x080047CC, 4, 0xF4000000),
    LiteralSpec("system_reset_prepare_control_register", 0x080047D0, 4, 0xFF00001C),
)

SYSTEM_POWER_REBOOT_CALLERS = U32TableSpec(
    "system_power_reboot_callers",
    0x09F74958,
    (0x0CBFECD8, 0x0CBFEBC4, 0x0CBFED68, 0x0CBFE488),
)

SYSTEM_CTRL_HIGH_STATE_TABLES = U32TableSpec(
    "system_ctrl_high_state_tables",
    0x09F74938,
    (0x09F748D4, 0x09F748E8, 0x09F748FC, 0x09F74910, 0x09F74924),
)

SYSTEM_CTRL_POWER_LOW_STATE_TABLES = U32TableSpec(
    "system_ctrl_power_low_state_tables",
    0x09F74924,
    (0x0962718C, 0x096271AC, 0x096271CC, 0x096271EC, 0x0962720C),
)

SYSTEM_CTRL_POWER_LOW2_HANDLERS = U32TableSpec(
    "system_ctrl_power_low2_handlers",
    0x096271CC,
    (
        0x082CBD98,
        0x082CBD3C,
        0x082CB48C,
        0x082CB48C,
        0x082CB48C,
        0x082CBDF0,
        0x082CBD78,
        0x082CBD78,
    ),
)

SYSTEM_CTRL_POWER_LOW3_HANDLERS = U32TableSpec(
    "system_ctrl_power_low3_handlers",
    0x096271EC,
    (
        0x082CBE08,
        0x082CBE84,
        0x082CB48C,
        0x082CB48C,
        0x082CBF40,
        0x082CC0A8,
        0x082CC124,
        0x082CC1C8,
    ),
)

SYSTEM_CTRL_POWER_LOW4_HANDLERS = U32TableSpec(
    "system_ctrl_power_low4_handlers",
    0x0962720C,
    (
        0x082CC23C,
        0x082CB48C,
        0x082CB48C,
        0x082CB48C,
        0x082CB870,
        0x082CB9A4,
        0x082CB48C,
        0x082CB48C,
    ),
)

SYS_LOAD_RESTART_LITERALS = (
    LiteralSpec("system_load_completion_timeout_ms", 0x082D377C, 2, 0x1388),
    LiteralSpec("system_load_result_attribute_getter", 0x082D3608, 4, 0x082D1888),
    LiteralSpec("system_load_result_source_getter", 0x082D360C, 4, 0x082D1D80),
    LiteralSpec("system_load_result_disc_eject", 0x082D3610, 4, 0x0848B1FC),
    LiteralSpec(
        "system_load_completion_media_source_getter", 0x082D37EC, 4, 0x082D1D80
    ),
    LiteralSpec("system_load_completion_media_disc_eject", 0x082D37F0, 4, 0x0848B1FC),
    LiteralSpec("system_load_completion_media_reboot", 0x082D37F4, 4, 0x082BE0E4),
    LiteralSpec("iom_display_eject_command_type", 0x0848B240, 2, 0x04DA),
    LiteralSpec("iom_display_eject_command_subtype", 0x0848B242, 2, 0x1008),
    LiteralSpec("iom_display_eject_destination", 0x0848B24C, 4, 0x0CBFECC4),
    LiteralSpec("iom_display_eject_sender", 0x0848B250, 4, 0x08209D74),
    LiteralSpec("hmi_ready_component_restart_target", 0x090C287C, 4, 0x082D0F94),
)

SYS_LOAD_DRIVE_INFO_LITERALS = (
    LiteralSpec("drive_info_change_register_dvd_call", 0x082D071C, 4, 0x082D03D0),
    LiteralSpec("drive_info_data_register_dvd_call", 0x082D0720, 4, 0x082D04A0),
    LiteralSpec("drive_info_obstacle_register_dvd_call", 0x082D0724, 4, 0x082D056C),
    LiteralSpec("drive_info_change_dvd_type_instruction", 0x082D068E, 2, 0xE400),
    LiteralSpec("drive_info_data_dvd_type_instruction", 0x082D0694, 2, 0xE400),
    LiteralSpec("drive_info_obstacle_dvd_type_instruction", 0x082D069A, 2, 0xE400),
    LiteralSpec("drive_info_change_cf_type_instruction", 0x082D069E, 2, 0xE401),
    LiteralSpec("drive_info_data_cf_type_instruction", 0x082D06A2, 2, 0xE401),
    LiteralSpec("drive_info_obstacle_cf_type_instruction", 0x082D06A6, 2, 0xE401),
    LiteralSpec("drive_info_event_destination", 0x082D0480, 4, 0x0CBFECD8),
    LiteralSpec("drive_info_event_parameter_builder", 0x082D0484, 4, 0x0836B19E),
    LiteralSpec(
        "drive_info_dvd_change_event_parameter_instruction", 0x082D0404, 2, 0xE601
    ),
    LiteralSpec(
        "drive_info_cf_change_event_parameter_instruction", 0x082D040C, 2, 0xE611
    ),
    LiteralSpec("drive_info_change_mask_instruction", 0x082D041C, 2, 0xE536),
    LiteralSpec("drive_info_change_event_setter", 0x082D0490, 4, 0x083A4A48),
    LiteralSpec("drive_info_type_dvd_text", 0x083A4F2C, 4, 0x0966B424),
    LiteralSpec("drive_info_type_cf_text", 0x083A4F30, 4, 0x0966B438),
    LiteralSpec("drive_info_type_hdd_text", 0x083A4F34, 4, 0x0966B44C),
    LiteralSpec("drive_info_type_usb_text", 0x083A4F38, 4, 0x0966B460),
    LiteralSpec("drive_info_status_text_base", 0x083A50E0, 4, 0x0966B474),
    LiteralSpec("dvd_recognition_status_table", 0x0847F5DC, 4, 0x09F7F1B0),
    LiteralSpec("dvd_recognition_status_object_writer", 0x0847F5E0, 4, 0x083A47BC),
    LiteralSpec("dvd_nodisc_status_index_instruction", 0x084800AE, 2, 0xE405),
    LiteralSpec(
        "dvd_loadingway_state_9_status_index_instruction", 0x084803FA, 2, 0xE406
    ),
    LiteralSpec(
        "dvd_loadingway_state_7_status_index_instruction", 0x0848044E, 2, 0xE406
    ),
)

DVD_RECOGNITION_STATUS_TABLE = U32TableSpec(
    "dvd_recognition_status_values",
    0x09F7F1B0,
    (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x00),
)

DVD_MECHANISM_HANDLER_TABLE = U32TableSpec(
    "dvd_mechanism_status_handlers",
    0x09F7F278,
    (
        0x0847FF54,
        0x0847FF60,
        0x0847FFB4,
        0x084800A4,
        0x084800F8,
        0x08480218,
        0x084802E0,
        0x0848039C,
        0x084803F0,
        0x08480444,
        0x08480498,
    ),
)

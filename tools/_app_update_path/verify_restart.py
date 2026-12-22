"""Contract verifier for program-load completion, SYS_ctrl power shutdown, and APP-to-BOT restart."""

from __future__ import annotations

from typing import Any

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
)

from .constants import (
    APP_RESTART_VECTOR,
    BOT_RESTART_VECTOR_OFFSET,
    DRIVE_INFO_TYPE_NAMES,
)
from .models_state import (
    drive_info_change_mask_statuses,
    drive_info_recognition_status_name,
    sh4_physical_address,
    sys_ctrl_event_index,
    sys_load_completion_media_action,
    sys_load_event_index,
    sys_load_loading_complete_action,
    sys_load_loading_result_action,
    sys_load_loading_result_eject_action,
    sys_load_upload_complete_action,
    system_ctrl_power_handler_address,
    system_power_reboot_path,
)
from .primitives import (
    verify_literal,
    verify_sys_load_state_names,
    verify_u32_table,
)
from .tables_reboot import (
    DVD_MECHANISM_HANDLER_TABLE,
    DVD_RECOGNITION_STATUS_TABLE,
    ROOT_SYSTEM_TASK_LITERALS,
    ROOT_SYSTEM_TASKS,
    SYS_LOAD_DRIVE_INFO_LITERALS,
    SYS_LOAD_RESTART_LITERALS,
    SYSTEM_CTRL_DISPATCH_LITERALS,
    SYSTEM_CTRL_HIGH_STATE_TABLES,
    SYSTEM_CTRL_POWER_LOW2_HANDLERS,
    SYSTEM_CTRL_POWER_LOW3_HANDLERS,
    SYSTEM_CTRL_POWER_LOW4_HANDLERS,
    SYSTEM_CTRL_POWER_LOW_STATE_TABLES,
    SYSTEM_LOW_LEVEL_RESET_LITERALS,
    SYSTEM_POWER_COMPLETION_LITERALS,
    SYSTEM_POWER_REBOOT_CALLERS,
    SYSTEM_POWER_REBOOT_LITERALS,
    SYSTEM_REBOOT_LITERALS,
)
from .tables_sys_load import (
    SYS_LOAD_LOADING_COMPLETE_TABLE,
    SYS_LOAD_LOADING_MEDIA_EJECT_TABLE,
    SYS_LOAD_LOADING_TABLE,
    SYS_LOAD_STATE_HANDLERS,
    SYS_LOAD_UPLOAD_COMPLETE_TABLE,
)


def _verify_drive_info_tables(
    data: bytes,
    mapping: AddressMap,
) -> tuple[dict[str, Any], dict[str, Any], list[tuple[int, str]]]:
    dvd_recognition_status_table = verify_u32_table(
        data,
        mapping,
        DVD_RECOGNITION_STATUS_TABLE,
    )
    dvd_mechanism_handler_table = verify_u32_table(
        data,
        mapping,
        DVD_MECHANISM_HANDLER_TABLE,
    )
    drive_info_change_statuses = drive_info_change_mask_statuses(0x36)
    if drive_info_change_statuses != [
        (0x02, "RECOGCOMP"),
        (0x04, "EJECTWAY"),
        (0x10, "NODISC"),
        (0x20, "LOADINGWAY"),
    ]:
        raise AppImageError("unexpected SYS_Load DriveInfo change mask semantics")
    if DVD_RECOGNITION_STATUS_TABLE.values[5:7] != (0x10, 0x20):
        raise AppImageError("unexpected DVD recognition-status publisher table")
    if DVD_MECHANISM_HANDLER_TABLE.values[3] != 0x084800A4:
        raise AppImageError("unexpected DVD NODISC producer handler")
    if DVD_MECHANISM_HANDLER_TABLE.values[8:10] != (0x084803F0, 0x08480444):
        raise AppImageError("unexpected DVD LOADINGWAY producer handlers")
    return (
        dvd_recognition_status_table,
        dvd_mechanism_handler_table,
        drive_info_change_statuses,
    )


def _verify_root_tasks(
    data: bytes,
    mapping: AddressMap,
) -> list[dict[str, Any]]:
    root_tasks = []
    for name, name_address, entry_address, control_address in ROOT_SYSTEM_TASKS:
        expected_name = name.encode("ascii") + b"\x00"
        name_offset = mapping.address_to_offset(name_address, len(expected_name))
        if data[name_offset : name_offset + len(expected_name)] != expected_name:
            raise AppImageError(f"root system task name mismatch for {name}")
        mapping.address_to_offset(entry_address, 2)
        root_tasks.append(
            {
                "name": name,
                "name_address": hex32(name_address),
                "entry_address": hex32(entry_address),
                "control_address": hex32(control_address),
            }
        )
    return root_tasks


def _build_sys_load_event_map() -> list[dict[str, Any]]:
    event_inputs = (
        (0x007D, 0, 6),
        (0x007D, 1, 7),
        (0x007D, 2, 2),
        (0x007D, 3, 3),
        (0x007D, 4, 10),
        (0x007D, 5, 12),
        (0x007D, 6, 13),
        (0x007D, 7, 14),
        (0x007D, 8, 15),
        (0x07D0, 1, 1),
        (0x00A0, 0x14, 16),
        (0x00A3, 0, 4),
        (0x00A4, 0, 5),
        (0x00A5, 0, 11),
        (0x00CD, 0, 8),
        (0x008E, 0, 9),
    )
    event_map = []
    for message_type, subtype, expected_index in event_inputs:
        actual_index = sys_load_event_index(message_type, subtype)
        if actual_index != expected_index:
            raise AppImageError(
                f"unexpected SYS_Load event mapping for 0x{message_type:04x}/"
                f"0x{subtype:02x}: {actual_index}"
            )
        event_map.append(
            {
                "message_type": f"0x{message_type:04x}",
                "subtype": f"0x{subtype:02x}",
                "event_index": actual_index,
            }
        )
    return event_map


def _build_sys_ctrl_event_map() -> list[dict[str, Any]]:
    ctrl_event_inputs = (
        (0x7595, 0, None, 1),
        (0x0091, 0, None, 2),
        (0x00A0, 0x0D, None, 3),
        (0x00A1, 0, 0x00010000, 4),
        (0x00A0, 0x0A, None, 5),
        (0x0064, 0, None, 6),
        (0x008D, 0, None, 7),
    )
    ctrl_event_map = []
    for message_type, subtype, payload_signature, expected_index in ctrl_event_inputs:
        actual_index = sys_ctrl_event_index(
            message_type,
            subtype,
            payload_signature,
        )
        if actual_index != expected_index:
            raise AppImageError(
                f"unexpected SYS_ctrl event mapping for 0x{message_type:04x}/"
                f"0x{subtype:02x}: {actual_index}"
            )
        ctrl_event_map.append(
            {
                "message_type": f"0x{message_type:04x}",
                "subtype": f"0x{subtype:02x}",
                "payload_signature": (
                    hex32(payload_signature) if payload_signature is not None else None
                ),
                "event_index": actual_index,
            }
        )
    return ctrl_event_map


def _verify_power_and_completion_models() -> tuple[
    dict[str, int],
    dict[str, dict[str, Any]],
    int,
    dict[str, str],
    dict[str, str],
]:
    selected_power_handlers = {
        "reboot_request": system_ctrl_power_handler_address(3, 6),
        "shutdown_wait_entry": system_ctrl_power_handler_address(4, 0),
        "shutdown_ack": system_ctrl_power_handler_address(4, 4),
        "shutdown_timeout": system_ctrl_power_handler_address(4, 5),
        "restart_entry": system_ctrl_power_handler_address(2, 0),
    }
    expected_power_handlers = {
        "reboot_request": 0x082CC124,
        "shutdown_wait_entry": 0x082CC23C,
        "shutdown_ack": 0x082CB870,
        "shutdown_timeout": 0x082CB9A4,
        "restart_entry": 0x082CBD98,
    }
    if selected_power_handlers != expected_power_handlers:
        raise AppImageError(
            f"unexpected SYS_ctrl power handler selection: {selected_power_handlers}"
        )

    power_paths = {
        "no_stage3_recipient": system_power_reboot_path(
            caller_allowed=True,
            group1_pending=False,
            group2_pending=False,
            stage3_request_sent=False,
            terminal_event=None,
        ),
        "stage3_ack": system_power_reboot_path(
            caller_allowed=True,
            group1_pending=False,
            group2_pending=False,
            stage3_request_sent=True,
            terminal_event="ack",
        ),
        "stage3_timeout": system_power_reboot_path(
            caller_allowed=True,
            group1_pending=False,
            group2_pending=False,
            stage3_request_sent=True,
            terminal_event="timeout",
        ),
    }
    if not all(path["finalizer_reached"] for path in power_paths.values()):
        raise AppImageError("reviewed SYS power terminal path does not reach finalizer")

    restart_physical_address = sh4_physical_address(APP_RESTART_VECTOR)
    if restart_physical_address != BOT_RESTART_VECTOR_OFFSET:
        raise AppImageError("APP restart vector does not resolve to BOT offset 0x30")

    completion_media_actions = {
        "post_eject_status": sys_load_completion_media_action(6, 0x10),
        "eject_request_status": sys_load_completion_media_action(6, 0x20),
        "non_dvd_source": sys_load_completion_media_action(1, 0x10),
    }
    if completion_media_actions != {
        "post_eject_status": "request_system_reboot",
        "eject_request_status": "request_disc_eject",
        "non_dvd_source": "stay",
    }:
        raise AppImageError("unexpected SYS_Load completion media actions")
    completion_auto_eject_actions = {
        "safe_recovery_marker": sys_load_loading_result_eject_action(1, 0x3030, 6),
        "primary_attribute_zero": sys_load_loading_result_eject_action(1, 0, 6),
        "non_dvd_source": sys_load_loading_result_eject_action(1, 0x3030, 1),
        "requester_mode": sys_load_loading_result_eject_action(11, 0x3030, 6),
    }
    if completion_auto_eject_actions != {
        "safe_recovery_marker": "request_disc_eject",
        "primary_attribute_zero": "no_eject",
        "non_dvd_source": "no_eject",
        "requester_mode": "no_eject",
    }:
        raise AppImageError("unexpected SYS_Load completion eject actions")

    return (
        expected_power_handlers,
        power_paths,
        restart_physical_address,
        completion_media_actions,
        completion_auto_eject_actions,
    )


def verify_restart_contract(
    data: bytes,
    mapping: AddressMap,
    strings_by_category: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    root_literals = [
        verify_literal(data, mapping, spec) for spec in ROOT_SYSTEM_TASK_LITERALS
    ]
    reboot_literals = [
        verify_literal(data, mapping, spec) for spec in SYSTEM_REBOOT_LITERALS
    ]
    ctrl_literals = [
        verify_literal(data, mapping, spec) for spec in SYSTEM_CTRL_DISPATCH_LITERALS
    ]
    power_literals = [
        verify_literal(data, mapping, spec) for spec in SYSTEM_POWER_REBOOT_LITERALS
    ]
    completion_literals = [
        verify_literal(data, mapping, spec) for spec in SYSTEM_POWER_COMPLETION_LITERALS
    ]
    low_level_literals = [
        verify_literal(data, mapping, spec) for spec in SYSTEM_LOW_LEVEL_RESET_LITERALS
    ]
    load_literals = [
        verify_literal(data, mapping, spec) for spec in SYS_LOAD_RESTART_LITERALS
    ]
    drive_info_literals = [
        verify_literal(data, mapping, spec) for spec in SYS_LOAD_DRIVE_INFO_LITERALS
    ]
    (
        dvd_recognition_status_table,
        dvd_mechanism_handler_table,
        drive_info_change_statuses,
    ) = _verify_drive_info_tables(data, mapping)
    root_tasks = _verify_root_tasks(data, mapping)
    state_tables = [
        verify_u32_table(data, mapping, SYS_LOAD_STATE_HANDLERS),
        verify_u32_table(data, mapping, SYS_LOAD_LOADING_TABLE),
        verify_u32_table(data, mapping, SYS_LOAD_LOADING_MEDIA_EJECT_TABLE),
        verify_u32_table(data, mapping, SYS_LOAD_LOADING_COMPLETE_TABLE),
        verify_u32_table(data, mapping, SYS_LOAD_UPLOAD_COMPLETE_TABLE),
    ]
    state_names = verify_sys_load_state_names(data, mapping)
    power_callers = verify_u32_table(data, mapping, SYSTEM_POWER_REBOOT_CALLERS)
    power_state_tables = [
        verify_u32_table(data, mapping, spec)
        for spec in (
            SYSTEM_CTRL_HIGH_STATE_TABLES,
            SYSTEM_CTRL_POWER_LOW_STATE_TABLES,
            SYSTEM_CTRL_POWER_LOW2_HANDLERS,
            SYSTEM_CTRL_POWER_LOW3_HANDLERS,
            SYSTEM_CTRL_POWER_LOW4_HANDLERS,
        )
    ]
    event_map = _build_sys_load_event_map()
    ctrl_event_map = _build_sys_ctrl_event_map()
    (
        selected_power_handlers,
        power_paths,
        restart_physical_address,
        completion_media_actions,
        completion_auto_eject_actions,
    ) = _verify_power_and_completion_models()

    return {
        "root_system_tasks": {
            "initializer_address": hex32(0x082116E4),
            "tasks": root_tasks,
            "verified_literals": root_literals,
            "relationship": (
                "The root initializer creates SYS_shell and SYS_ctrl independently of the "
                "PLD task descriptor table."
            ),
        },
        "system_load_dispatch": {
            "state_selector_address": hex32(0x082D1DA8),
            "event_mapper_address": hex32(0x082D1DE0),
            "event_map": event_map,
            "state_names": state_names,
            "verified_tables": state_tables,
        },
        "program_load_completion": {
            "loading_result": {
                "handler_address": hex32(0x082D3534),
                "event_index": 8,
                "message_type": "0x00cd",
                "ordinary_modes": {
                    "condition": "load mode is outside 11..13",
                    "action": sys_load_loading_result_action(2),
                    "next_state": 14,
                    "next_state_name": "DSYS_LOAD_FNCSTS_LOADING_COMP",
                },
                "modes_11_through_13": {
                    "action": sys_load_loading_result_action(11),
                    "next_state": 1,
                    "next_state_name": "DSYS_LOAD_FNCSTS_NORMAL",
                },
            },
            "acknowledgement_chain": [
                {
                    "producer": "PLD_Mgr",
                    "address": hex32(0x082DE23C),
                    "action": "map PLD result to 0..3 and send HMI event 0x68",
                },
                {
                    "producer": "HMI",
                    "address": hex32(0x090C267C),
                    "action": (
                        "render the result and call SYS_Load_readyCompRestart at "
                        "0x082d0f94"
                    ),
                },
                {
                    "producer": "SYS_Load_readyCompRestart",
                    "address": hex32(0x082D0F94),
                    "message_type": "0x007d",
                    "subtype": "0x01",
                    "event_index": sys_load_event_index(0x007D, 1),
                },
            ],
            "timer_fallback": {
                "state_entry_address": hex32(0x082D3760),
                "timeout_ms": 5000,
                "message_type": "0x00a0",
                "subtype": "0x14",
                "event_index": sys_load_event_index(0x00A0, 0x14),
            },
            "ack_and_timeout_handler_equivalence": {
                "ack_handler_address": hex32(0x082D37F8),
                "timeout_handler_address": hex32(0x082D3920),
                "byte_identical": True,
                "behavior": "cancel the timer and apply the same load-mode branch",
            },
            "mode_1_restart_owner": {
                "state": 14,
                "state_name": "DSYS_LOAD_FNCSTS_LOADING_COMP",
                "event_index": sys_load_event_index(0x07D0, 1),
                "event_message": {
                    "type": "0x07d0",
                    "subtype": "0x01",
                    "payload_offset": "0x1c",
                },
                "handler_address": hex32(0x082D3788),
                "required_source_object": 6,
                "source_meaning": "DVD",
                "source_getter_address": hex32(0x082D1D80),
                "payload_actions": {
                    "0x10": completion_media_actions["post_eject_status"],
                    "0x20": completion_media_actions["eject_request_status"],
                    "other": "stay",
                },
                "reboot_request_address": hex32(0x082BE0E4),
                "disc_eject_request": {
                    "address": hex32(0x0848B1FC),
                    "diagnostic_name": "IOM_Dsp_ejectDisc",
                    "message_type": "0x04da",
                    "message_subtype": "0x1008",
                    "destination_control_address": hex32(0x0CBFECC4),
                },
                "interpretation": (
                    "SYS_Load owns the ordinary mode-1 restart after the DVD object-change "
                    "event reaches completion state 14 with NODISC payload 0x10. "
                    "LOADINGWAY payload 0x20 requests disc eject through the same state "
                    "handler."
                ),
            },
            "drive_info_event_contract": {
                "initializer_address": hex32(0x082D067C),
                "registered_types": [
                    {
                        "type": 0,
                        "name": DRIVE_INFO_TYPE_NAMES[0],
                        "event_parameter": "0x01",
                    },
                    {
                        "type": 1,
                        "name": DRIVE_INFO_TYPE_NAMES[1],
                        "event_parameter": "0x11",
                    },
                ],
                "type_name_evidence": strings_by_category["drive_info_type"],
                "change_status_mask": "0x36",
                "subscribed_statuses": [
                    {"value": f"0x{value:02x}", "name": name}
                    for value, name in drive_info_change_statuses
                ],
                "recognition_status_name_evidence": strings_by_category[
                    "drive_info_status"
                ],
                "dvd_status_writer": {
                    "address": hex32(0x0847F500),
                    "object_writer_address": hex32(0x083A47BC),
                    "value_table": dvd_recognition_status_table,
                    "mechanism_handler_table": dvd_mechanism_handler_table,
                    "nodisc_producer": {
                        "address": hex32(0x084800A4),
                        "writer_index": 5,
                        "published_value": "0x10",
                        "published_name": drive_info_recognition_status_name(0x10),
                    },
                    "loadingway_producers": [
                        {
                            "address": hex32(address),
                            "writer_index": 6,
                            "published_value": "0x20",
                            "published_name": drive_info_recognition_status_name(0x20),
                        }
                        for address in (0x084803F0, 0x08480444)
                    ],
                },
                "conditional_completion_handshake": [
                    {
                        "payload": "0x20",
                        "status": drive_info_recognition_status_name(0x20),
                        "action": completion_media_actions["eject_request_status"],
                    },
                    {
                        "payload": "0x10",
                        "status": drive_info_recognition_status_name(0x10),
                        "action": completion_media_actions["post_eject_status"],
                    },
                ],
                "verified_literals": drive_info_literals,
                "boundary": (
                    "The exact APP binds both payload values to canonical DriveInfo names, "
                    "the DVD publisher table, and concrete producer handlers. Static code "
                    "does not establish the runtime delay or guarantee that the owned X2J "
                    "mechanism emits LOADINGWAY followed by NODISC for every update disc."
                ),
            },
            "loading_result_auto_eject": {
                "handler_address": hex32(0x082D3534),
                "condition": {
                    "load_mode": "outside 11..13",
                    "attribute_storage_address": hex32(0x0A6825F0),
                    "attribute_value": "0x3030",
                    "attribute_source": "synthetic SAFE_FILE_READING route marker",
                    "source_object": 6,
                },
                "action": completion_auto_eject_actions["safe_recovery_marker"],
                "zero_attribute_action": completion_auto_eject_actions[
                    "primary_attribute_zero"
                ],
                "boundary": (
                    "The direct automatic-eject branch requires the synthetic SAFE recovery "
                    "marker 0x3030. Exact package bytes remain separate evidence and do not "
                    "select this marker-producing callback."
                ),
            },
            "loading_complete_mode_actions": [
                {
                    "load_modes": [2, 3, 4],
                    "selected_component_index": 0,
                    "action": sys_load_loading_complete_action(2, 0, 7),
                },
                {
                    "load_modes": [2, 3, 4],
                    "selected_component_index": "nonzero",
                    "action": sys_load_loading_complete_action(2, 1, 7),
                },
                {
                    "load_modes": [6, 7, 8, 9, 10],
                    "selected_component_index": "any",
                    "action": sys_load_loading_complete_action(6, 0, 7),
                    "next_state": 15,
                    "next_state_name": "DSYS_LOAD_FNCSTS_UPLOAD_COMP_WAIT",
                },
                {
                    "load_modes": [0, 1, 5, 11, 12, 13],
                    "selected_component_index": "any",
                    "action": sys_load_loading_complete_action(1, 0, 7),
                },
            ],
            "upload_complete_wait": {
                "entry_address": hex32(0x082D3990),
                "ack_handler_address": hex32(0x082D3A00),
                "message_type": "0x007d",
                "subtype": "0x06",
                "event_index": sys_load_event_index(0x007D, 6),
                "action": sys_load_upload_complete_action(13),
            },
            "media_eject_state": {
                "state": 13,
                "name": "DSYS_LOAD_FNCSTS_LOADING_MEDIA_EJECT",
                "role": (
                    "handle an interrupted load while the selected medium is absent and "
                    "resume loading after reinsertion"
                ),
                "normal_completion_restart_trigger": False,
            },
            "verified_literals": load_literals,
        },
        "system_reboot_request": {
            "address": hex32(0x082BE0E4),
            "persistent_marker": {
                "address": hex32(0xB5FFFF84),
                "word_little_endian": "0x544f4f42",
                "ascii": "BOOT",
            },
            "message": {
                "destination_control_address": hex32(0x0CBFECD8),
                "destination_task": "SYS_ctrl",
                "type": "0x0064",
                "timeout_ms": 5000,
            },
            "optional_hook_address": hex32(0x0D1B3C38),
            "send_failure_path": {
                "condition": "message sender returns -1",
                "release_argument": -1,
                "delay_argument": 30,
                "reset_wrapper_address": hex32(0x0820BD1C),
                "converges_with_system_power_finalizer": True,
            },
            "verified_literals": reboot_literals,
        },
        "system_ctrl_power_dispatch": {
            "event_mapper_address": hex32(0x082CA21E),
            "dispatcher_address": hex32(0x082CA538),
            "handler_selector_address": hex32(0x082CA164),
            "transition_dispatch_address": hex32(0x082CA400),
            "event_map": ctrl_event_map,
            "power_high_state": 4,
            "selected_handlers": {
                key: hex32(value) for key, value in selected_power_handlers.items()
            },
            "transition_result_2": {
                "meaning": "low-state change",
                "entry_event_index": 0,
                "sequence": [
                    "save the prior low state",
                    "select and call event 0 for the requested low state",
                    "commit the requested low state",
                ],
            },
            "verified_tables": power_state_tables,
            "verified_literals": ctrl_literals,
        },
        "system_power_reboot_handler": {
            "address": hex32(0x082CC124),
            "allowed_callers": {
                "table": power_callers,
                "identified": [
                    {"name": "SYS_ctrl", "control_address": hex32(0x0CBFECD8)},
                    {"name": "PLD_Mgr", "control_address": hex32(0x0CBFEBC4)},
                    {
                        "name": "unidentified_control_block",
                        "control_address": hex32(0x0CBFED68),
                    },
                    {"name": "SYS_shell", "control_address": hex32(0x0CBFE488)},
                ],
            },
            "accepted_transition": {
                "precondition": "neither shutdown group 1 nor group 2 is pending",
                "release_mask": "0x00300000",
                "request_argument": 1,
                "deadline_ticks": 80000,
                "stored_state": 4,
                "transition_result": 2,
            },
            "stage3_terminal_paths": {
                "request_group": 3,
                "ack_event": {
                    "event_index": 4,
                    "handler_address": hex32(0x082CB870),
                    "message_stage": 3,
                },
                "timeout_event": {
                    "event_index": 5,
                    "handler_address": hex32(0x082CB9A4),
                },
                "stage3_completion_address": hex32(0x082CA0F4),
                "stage3_release_mask": "0x00400000",
                "next_low_state": 2,
                "restart_entry_address": hex32(0x082CBD98),
                "restart_entry_condition": "saved previous low state equals 4",
                "restart_entry_deadline_ticks": 20000,
                "terminal_models": power_paths,
            },
            "verified_literals": power_literals,
            "completion_verified_literals": completion_literals,
        },
        "app_to_bot_restart": {
            "system_power_finalizer": {
                "address": hex32(0x082CA880),
                "release_argument": -1,
                "delay_argument": 30,
                "reset_wrapper_address": hex32(0x0820BD1C),
            },
            "reset_wrapper": {
                "address": hex32(0x0820BD1C),
                "optional_callback_pointer_address": hex32(0x0CBFEAD4),
                "low_level_reset_address": hex32(0x080037A0),
                "low_level_argument": 0,
            },
            "low_level_reset": {
                "address": hex32(0x080037A0),
                "prepare_wrapper_address": hex32(0x080047E0),
                "prepare_argument": 1,
                "restart_argument_expression": "input | 0x0a",
                "restart_argument": "0x0000000a",
                "call_target": hex32(APP_RESTART_VECTOR),
                "target_region": "SH-4 P2 uncached alias",
                "physical_address": hex32(restart_physical_address),
                "bot_file_offset": hex_offset(BOT_RESTART_VECTOR_OFFSET),
            },
            "verified_literals": low_level_literals,
            "cross_image_evidence": "refs/firmware-package-evidence.json",
            "interpretation": (
                "The owned X2J APP calls the uncached alias of physical address 0x30. "
                "The acquired European BOT images are verified separately at that exact "
                "file-backed vector."
            ),
        },
        "verified_region_ids": [
            "root_system_task_creation",
            "system_reboot_request",
            "system_ctrl_event_mapper",
            "system_ctrl_handler_selector",
            "system_ctrl_transition_dispatch",
            "system_ctrl_dispatch",
            "system_power_reboot_handler",
            "system_power_stage3_request",
            "system_power_ack_tracker",
            "system_power_ack_handler",
            "system_power_timeout_handler",
            "system_power_stage3_completion",
            "system_ctrl_state_change_result",
            "system_power_shutdown_wait_entry",
            "system_power_restart_entry",
            "system_power_finalizer",
            "system_reset_wrapper",
            "system_low_level_reset",
            "system_reset_prepare_wrapper",
            "system_reset_prepare_uncached_body",
            "system_load_ready_component_restart",
            "system_load_state_dispatch",
            "system_load_event_mapper",
            "system_load_drive_info_object_resolver",
            "system_load_drive_info_change_registration",
            "system_load_drive_info_initializer",
            "drive_info_type_debug_selector",
            "drive_info_recognition_status_debug",
            "dvd_recognition_status_writer",
            "dvd_nodisc_status_producer",
            "dvd_loadingway_status_producer_state_9",
            "dvd_loadingway_status_producer_state_7",
            "system_load_loading_result",
            "system_load_loading_complete_entry",
            "system_load_loading_complete_media_event",
            "system_load_loading_complete_ack",
            "system_load_loading_complete_result",
            "system_load_loading_complete_timeout",
            "system_load_upload_complete_entry",
            "system_load_upload_complete_ack",
            "iom_display_eject_disc",
            "pld_completion_hmi_notification",
            "hmi_program_load_completion",
        ],
        "boundary": (
            "The exact owned X2J APP establishes the ordinary mode-1 completion-media "
            "restart owner, the SYS_ctrl power shutdown branches, finalizer, reset wrapper, "
            "and direct call to P2 address 0xa0000030. That address resolves to physical BOT "
            "offset 0x30, not to the separate BOT reset primitive at 0x32b98. No target X2J "
            "BOT image is available, so the code executed at offset 0x30 on the owned target "
            "remains unverified."
        ),
    }

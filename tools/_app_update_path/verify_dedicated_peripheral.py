"""Contract verifier for dedicated peripheral (DVD mechanism and BTFW) updates."""

from __future__ import annotations

from typing import Any

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
)

from .constants import (
    DVD_MECHANISM_EVENT_COUNT,
    DVD_MECHANISM_TRANSITION_MATRIX_ADDRESS,
    DVD_MECHANISM_TRANSITION_STATE_COUNT,
)
from .models_package import pld_logical_path
from .models_state import dvd_mechanism_handler_occurrences
from .primitives import (
    verify_literal,
    verify_u32_table,
)
from .regions import REGIONS
from .tables_pld_sequences import PLD_PERIPHERAL_COMPONENTS
from .tables_transport import (
    DEDICATED_PERIPHERAL_UPDATE_LITERALS,
    PLD_BACKGROUND_ECU_ALTERNATE_RECORDS,
    PLD_BACKGROUND_ECU_DEFAULT_RECORDS,
)


def verify_dedicated_peripheral_update_contract(
    data: bytes,
    mapping: AddressMap,
    strings_by_category: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    required_region_ids = {
        "system_load_end_ecu",
        "system_load_ecu_registration_wrapper",
        "system_load_ecu_registration",
        "peripheral_source_path_router",
        "pld_background_record_lookup",
        "pld_background_message_builder",
        "pld_background_ecu_initializer",
        "pld_background_ecu_start",
        "dvd_mechanism_dispatcher",
        "dvd_mechanism_state_setter",
        "dvd_package_start_handler",
        "dvd_package_message_selector",
        "dvd_package_start_dispatch",
        "dvd_mechanism_status_mapper",
        "dvd_mechanism_transition_matrix",
        "dvd_completion_arming_handler",
        "dvd_update_start_handler",
        "dvd_update_write_handler",
        "dvd_update_retry_handler",
        "dvd_update_source_opener",
        "dvd_update_writer",
        "btfw_sub_reader",
        "btfw_motor_reader",
        "btfw_update_practice",
        "btfw_update_orchestrator",
        "btfw_start_handler",
        "btfw_event_dispatcher",
        "mgr_bt_initialization",
        "btfw_system_message_broker",
        "mgr_bt_internal_message_builder",
    }
    region_ids = {spec.identifier for spec in REGIONS}
    missing_regions = sorted(required_region_ids - region_ids)
    if missing_regions:
        raise AppImageError(
            "dedicated peripheral update contract lacks regions: "
            + ", ".join(missing_regions)
        )

    literals = [
        verify_literal(data, mapping, spec)
        for spec in DEDICATED_PERIPHERAL_UPDATE_LITERALS
    ]
    expected_string_ids = [
        "dvd_update_source_opener_name",
        "dvd_update_writer_name",
        "btfw_start_request_name",
        "btfw_debug_start_request_name",
        "btfw_standard_start_request_name",
        "btfw_orchestrator_result_name",
        "btfw_completion_result_name",
    ]
    owner_strings = strings_by_category["dedicated_peripheral_update"]
    if [record["id"] for record in owner_strings] != expected_string_ids:
        raise AppImageError("dedicated peripheral update string set mismatch")

    background_record_tables = [
        verify_u32_table(data, mapping, spec)
        for spec in (
            PLD_BACKGROUND_ECU_DEFAULT_RECORDS,
            PLD_BACKGROUND_ECU_ALTERNATE_RECORDS,
        )
    ]

    dvd_matrix_base = DVD_MECHANISM_TRANSITION_MATRIX_ADDRESS
    dvd_matrix_stride = DVD_MECHANISM_EVENT_COUNT
    dvd_matrix_size = DVD_MECHANISM_TRANSITION_STATE_COUNT * DVD_MECHANISM_EVENT_COUNT
    dvd_matrix_offset = mapping.address_to_offset(dvd_matrix_base, dvd_matrix_size)
    dvd_matrix = data[dvd_matrix_offset : dvd_matrix_offset + dvd_matrix_size]
    exact_handler_occurrences = {
        0x0B: [(1, 14), (35, 14)],
        0x2D: [(32, 3)],
    }
    for handler_pool_index, expected in exact_handler_occurrences.items():
        actual = dvd_mechanism_handler_occurrences(
            dvd_matrix,
            handler_pool_index,
        )
        if actual != expected:
            raise AppImageError(
                "unexpected DVD mechanism transition occurrences for handler "
                f"0x{handler_pool_index:02x}: expected {expected}, got {actual}"
            )
    dvd_transitions = (
        (1, 12, 0x0A, 0x08482800, "package_start"),
        (32, 3, 0x2D, 0x084854D0, "source_open"),
        (34, 13, 0x2E, 0x084855D8, "write"),
        (35, 14, 0x0B, 0x08482870, "completion_arm"),
        (35, 19, 0x30, 0x084857C0, "retry_or_fail"),
    )
    for state, event_index, _, _, _ in dvd_transitions:
        expected_address = dvd_matrix_base + state * dvd_matrix_stride + event_index
        matching = [
            spec
            for spec in DEDICATED_PERIPHERAL_UPDATE_LITERALS
            if spec.address == expected_address and spec.width == 1
        ]
        if len(matching) != 1:
            raise AppImageError(
                f"DVD transition state {state} event {event_index} is not exact"
            )

    btfw_table_base = 0x09EF61F4
    btfw_event_count = 28
    btfw_start_event = 22
    for status in (0, 1):
        expected_address = (
            btfw_table_base + (status * btfw_event_count + btfw_start_event) * 4
        )
        matching = [
            spec
            for spec in DEDICATED_PERIPHERAL_UPDATE_LITERALS
            if spec.address == expected_address
            and spec.width == 4
            and spec.expected == 0x091DA92C
        ]
        if len(matching) != 1:
            raise AppImageError(
                f"BTFW status {status} event {btfw_start_event} entry is not exact"
            )

    return {
        "pld_schedule_relation": {
            "pld_peripheral_component_ids": [
                spec.component_id for spec in PLD_PERIPHERAL_COMPONENTS
            ],
            "pld_peripheral_component_range": [10, 17],
            "dvd_mechanism_is_pld_peripheral_component": False,
            "bluetooth_firmware_is_pld_peripheral_component": False,
            "shared_path_builder_only": True,
            "meaning": (
                "DVD_MEC and BTFW reuse the family-bound path builder but are executed by "
                "dedicated IOM and MGR_BT state machines outside the eight PLD peripheral "
                "component descriptors."
            ),
        },
        "source_path_router": {
            "region_id": "peripheral_source_path_router",
            "address": hex32(0x082D11D4),
            "path_builder_address": hex32(0x082DCD78),
            "output_capacity_bytes": 0x100,
            "request_selectors": [
                {
                    "request_selector": 9,
                    "path_selector": "0x1c",
                    "logical_path": pld_logical_path(0x1C, "X2J"),
                    "reviewed_caller": hex32(0x0848B74C),
                    "owner": "IOM mechanism update",
                },
                {
                    "request_selector": 10,
                    "path_selector": "0x1d",
                    "logical_path": pld_logical_path(0x1D, "X2J"),
                    "reviewed_callers": [hex32(0x0911040C), hex32(0x09111A94)],
                    "owner": "MGR_BT firmware update",
                },
            ],
        },
        "background_package_trigger": {
            "initializer_region_id": "pld_background_ecu_initializer",
            "producer_region_id": "pld_background_ecu_start",
            "record_lookup_region_id": "pld_background_record_lookup",
            "message_builder_region_id": "pld_background_message_builder",
            "record_count": 2,
            "record_stride_bytes": 0x110,
            "record_tables": background_record_tables,
            "records": [
                {
                    "index": 0,
                    "initial_destination_control": hex32(0),
                    "path_selector": "0x1c",
                    "logical_path": pld_logical_path(0x1C, "X2J"),
                    "completion_component_selector": 0,
                    "owner": "IOM mechanism state machine",
                },
                {
                    "index": 1,
                    "initial_destination_control": hex32(0),
                    "path_selector": "0x1d",
                    "logical_path": pld_logical_path(0x1D, "X2J"),
                    "completion_component_selector": 1,
                    "owner": "MGR_BT state machine",
                },
            ],
            "runtime_control_registration": {
                "wrapper_region_id": "system_load_ecu_registration_wrapper",
                "wrapper_address": hex32(0x082D105C),
                "record_writer_region_id": "system_load_ecu_registration",
                "record_writer_address": hex32(0x082DDA28),
                "accepted_record_indexes": [0, 1],
                "bluetooth_firmware": {
                    "initialization_region_id": "mgr_bt_initialization",
                    "initialization_address": hex32(0x091D6DC4),
                    "control_storage_address": hex32(0x0CBFEB44),
                    "record_index": 1,
                },
                "dvd_mechanism": {
                    "record_index": 0,
                    "exact_registration_caller_identified": False,
                },
            },
            "standard_message": {
                "message_type": "0x006d",
                "payload_words_at_offsets_0c_through_18": [0, 0, 0, 0],
                "mode_field_offset": "0x1c",
                "mode_field_value": 0,
                "send_api_address": hex32(0x08209D74),
            },
            "boundary": (
                "The exact runtime registration call for record 0 is not identified. The "
                "record role, standard message construction, IOM receiver, and downstream "
                "DVD state transitions are exact. Record 1 registration is directly bound "
                "to MGR_BT initialization."
            ),
        },
        "completion_bridge": {
            "region_id": "system_load_end_ecu",
            "address": hex32(0x082D1078),
            "message_type": "0x00dc",
            "destination_control_address": hex32(0x0CBFED14),
            "destination_task": "PLD_Exe",
            "component_selector_field": "second argument, copied without conversion",
            "result_field": {
                "first_argument_zero": 0,
                "first_argument_nonzero": -1,
            },
            "component_selectors": {
                "dvd_mechanism": 0,
                "bluetooth_firmware": 1,
            },
        },
        "dvd_mechanism": {
            "owner": "IOM mechanism state machine",
            "pld_peripheral_component": False,
            "dispatcher": {
                "region_id": "dvd_mechanism_dispatcher",
                "address": hex32(0x084817FC),
                "state_storage_address": hex32(0x0D3AA550),
                "state_setter_region_id": "dvd_mechanism_state_setter",
                "state_setter_address": hex32(0x08481BBC),
                "state_count": DVD_MECHANISM_TRANSITION_STATE_COUNT,
                "event_count": dvd_matrix_stride,
                "transition_matrix_address": hex32(dvd_matrix_base),
                "transition_matrix_region_id": "dvd_mechanism_transition_matrix",
                "handler_pool_address": hex32(0x09F7F2E0),
                "exact_handler_pool_index_occurrences": {
                    f"0x{handler_pool_index:02x}": [
                        {"state": state, "event_index": event_index}
                        for state, event_index in occurrences
                    ]
                    for handler_pool_index, occurrences in exact_handler_occurrences.items()
                },
                "transitions": [
                    {
                        "state": state,
                        "event_index": event_index,
                        "handler_pool_index": handler_pool_index,
                        "handler_address": hex32(handler_address),
                        "role": role,
                    }
                    for state, event_index, handler_pool_index, handler_address, role in dvd_transitions
                ],
            },
            "package_trigger": {
                "background_record_index": 0,
                "message_type": "0x006d",
                "message_mode_value": 0,
                "selector_region_id": "dvd_package_message_selector",
                "dispatch_region_id": "dvd_package_start_dispatch",
                "raw_event": "0x100c",
                "event_index": 12,
                "required_state": 1,
                "handler_pool_index": 0x0A,
                "handler_region_id": "dvd_package_start_handler",
                "handler_address": hex32(0x08482800),
                "actions": {
                    "sets_update_active_flag_address": hex32(0x0D3AA440),
                    "preparation_call_address": hex32(0x084754D8),
                    "next_state": 32,
                },
            },
            "source_open_trigger": {
                "mapper_region_id": "dvd_mechanism_status_mapper",
                "incoming_message_type": "0x04d3",
                "mechanism_status": "0x0000d002",
                "raw_event": "0x1003",
                "event_index": 3,
                "required_state": 32,
                "handler_pool_index": 0x2D,
            },
            "start": {
                "handler_region_id": "dvd_update_start_handler",
                "handler_address": hex32(0x084854D0),
                "gate": (
                    "message word at offset 0x10 equals zero and global byte "
                    "0x0d3aa448 equals zero"
                ),
                "source_opener_region_id": "dvd_update_source_opener",
                "source_opener_address": hex32(0x0848B74C),
                "source_path_request_selector": 9,
                "logical_path": pld_logical_path(0x1C, "X2J"),
            },
            "write": {
                "handler_region_id": "dvd_update_write_handler",
                "handler_address": hex32(0x084855D8),
                "transfer_initializer_address": hex32(0x0848BDF4),
                "transfer_descriptor_size_bytes": 12,
                "writer_region_id": "dvd_update_writer",
                "writer_address": hex32(0x0848BAFC),
                "writer_condition": "transfer length at descriptor offset 8 is positive",
                "successful_dispatch_next_state": 35,
            },
            "completion": {
                "pending_flag_address": hex32(0x0D3AA43C),
                "arming_handler_region_id": "dvd_completion_arming_handler",
                "arming_handler_address": hex32(0x08482870),
                "arming_handler_pool_index": 0x0B,
                "normal_trigger": {
                    "incoming_message_type": "0x04d3",
                    "mechanism_status": "0x0000d008",
                    "raw_event": "0x100e",
                    "event_index": 14,
                    "required_state": 35,
                    "handler_pool_index": 0x0B,
                },
                "shared_handler_occurrences": [
                    {"state": state, "event_index": event_index}
                    for state, event_index in exact_handler_occurrences[0x0B]
                ],
                "success_handoff": {
                    "reviewed_call_site": hex32(0x08487324),
                    "first_argument": 0,
                    "component_selector": 0,
                    "clears_pending_flag": True,
                },
                "retry_exhaustion": {
                    "handler_region_id": "dvd_update_retry_handler",
                    "handler_address": hex32(0x084857C0),
                    "maximum_retry_count": 3,
                    "first_argument": 1,
                    "component_selector": 0,
                },
                "interpretation": (
                    "The completion arming handler is shared with ordinary state 1 event 14. "
                    "The update-specific normal branch is exact because the write handler "
                    "sets state 35 and D008 maps to event 14 in that state."
                ),
            },
        },
        "bluetooth_firmware": {
            "owner": "MGR_BT state machine",
            "pld_peripheral_component": False,
            "runtime_control_registration": {
                "initialization_region_id": "mgr_bt_initialization",
                "initialization_address": hex32(0x091D6DC4),
                "control_storage_address": hex32(0x0CBFEB44),
                "registration_wrapper_address": hex32(0x082D105C),
                "background_record_index": 1,
            },
            "package_trigger": {
                "background_record_index": 1,
                "message_type": "0x006d",
                "message_mode_value": 0,
                "broker_region_id": "btfw_system_message_broker",
                "broker_address": hex32(0x091DDB54),
                "branch_predicate_address": hex32(0x091D6CE8),
                "predicate_nonzero_branch": {
                    "internal_message_builder_region_id": (
                        "mgr_bt_internal_message_builder"
                    ),
                    "internal_message_builder_address": hex32(0x091DDCD4),
                    "internal_message_type": "0x04c7",
                    "internal_event_index": 22,
                    "preserves_original_mode_field": True,
                    "dispatch_class": "0x0000",
                    "dispatcher_address": hex32(0x091DABC0),
                },
                "predicate_zero_branch": {
                    "debug_mode_minus_one_reports_completion": False,
                    "standard_mode_result": 0,
                    "standard_mode_component_selector": 1,
                    "completion_bridge_address": hex32(0x082D1078),
                },
            },
            "dispatcher": {
                "region_id": "btfw_event_dispatcher",
                "address": hex32(0x091DABC0),
                "event_source": "low 12 bits of the word at message offset 0x0a",
                "event_count": btfw_event_count,
                "status_count": 7,
                "handler_table_address": hex32(btfw_table_base),
                "start_event_index": btfw_start_event,
                "start_statuses": [0, 1],
                "start_handler_address": hex32(0x091DA92C),
            },
            "start": {
                "handler_region_id": "btfw_start_handler",
                "handler_address": hex32(0x091DA92C),
                "mode_source": "signed 32-bit field at message offset 0x1c",
                "debug_mode": {
                    "message_value": -1,
                    "orchestrator_argument": -1,
                    "reports_to_system_load": False,
                },
                "standard_mode": {
                    "other_message_values": True,
                    "orchestrator_argument": 1,
                    "orchestrator_minus_one_result": -1,
                    "other_orchestrator_result": 0,
                    "component_selector": 1,
                    "reports_to_system_load": True,
                },
            },
            "orchestrator": {
                "region_id": "btfw_update_orchestrator",
                "address": hex32(0x09112EE0),
                "practice_region_id": "btfw_update_practice",
                "practice_address": hex32(0x091129C8),
                "sequence": [
                    "initialize negotiation",
                    "send sub firmware",
                    "change baud rate",
                    "send block information and size",
                    "send motor firmware",
                    "verify checksum",
                    "restore serial settings and send reset",
                ],
                "source_readers": [
                    {
                        "role": "sub firmware",
                        "region_id": "btfw_sub_reader",
                        "address": hex32(0x0911040C),
                    },
                    {
                        "role": "motor firmware",
                        "region_id": "btfw_motor_reader",
                        "address": hex32(0x09111A94),
                    },
                ],
                "source_contract": {
                    "debug_mode_path": "/ECU_UP/BTFW",
                    "standard_mode_path_request_selector": 10,
                    "standard_mode_logical_path": pld_logical_path(0x1D, "X2J"),
                    "record_count_file_offset": "0x00000040",
                    "required_record_count": 2,
                    "record_name_probe_offsets": ["0x00000060", "0x000000b0"],
                    "record_base_offsets": ["0x00000050", "0x000000a0"],
                },
            },
            "completion": {
                "bridge_address": hex32(0x082D1078),
                "component_selector": 1,
                "orchestrator_return_minus_one": -1,
                "other_orchestrator_return": 0,
                "standard_mode_only": True,
            },
            "boundary": (
                "The package producer, record-1 registration, message broker, event-22 "
                "conversion, dispatch, loader, and completion behavior are exact. The "
                "hardware meaning and live result of the branch predicate remain "
                "unresolved."
            ),
        },
        "verified_tables": background_record_tables,
        "verified_literals": literals,
        "verified_strings": owner_strings,
        "verified_region_ids": sorted(required_region_ids),
        "boundary": (
            "The dedicated loaders and their SYS_Load completion messages are exact for the "
            "owned X2J APP. No update was executed, and target peripheral compatibility is not "
            "established by static control flow."
        ),
    }

"""Contract verifiers for PLD source/flash bridges and staged file updates."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
)

from .constants import (
    BOOT_FAMILY_SIZE,
    CANDIDATE_BOOT_FAMILY_BUFFER,
    DIRECTORY_PATH_OFFSET,
    INSTALLED_BOOT_FAMILY_BUFFER,
    LOADING_JOURNAL_FAMILY_SLOT_SIZE,
    LOADING_JOURNAL_PATH,
    LOADING_JOURNAL_SIZE,
    LOADING_STATUS_ERROR,
    LOADING_STATUS_INIT,
    LOADING_STATUS_LOAD,
    LOADING_STATUS_OK,
    LOADING_STATUS_SKIP,
    PLD_CANDIDATE_PATH_BUFFER,
    PLD_COMPONENT_EXECUTE_MESSAGE,
    PLD_OUTER_PACKAGE_ROOT,
    PLD_SOURCE_DESCRIPTOR_ADDRESS,
    PLD_SOURCE_PATH_BUFFER,
    PLD_SOURCE_ROOT_BUFFER,
    PLD_WORK_BUFFER_SIZE,
)
from .models_package import (
    family_logical_path,
    simulate_staged_file_transitions,
)
from .primitives import (
    verify_literal,
    verify_u32_table,
)
from .tables_package import (
    FLASH_SOURCE_BRIDGE_LITERALS,
    LOADING_JOURNAL_LITERALS,
    LOADING_JOURNAL_STATUS_FIELDS,
    PLD_SOURCE_BRIDGE_COMPONENTS,
    SOURCE_BRIDGE_LITERALS,
    STAGED_COMPONENTS,
    STAGED_HANDLER_TABLE,
    STAGED_OPERATIONS,
    STAGING_LITERALS,
)
from .tables_pld_states import (
    PLD_APP_DSP_XTP_EVENT_TABLES,
    PLD_BOOT_EVENT_TABLE,
    PLD_FLASH_SOURCE_BRIDGE_COMPONENTS,
    PLD_SKIN_EVENT_TABLE,
    PLD_SPLASH_EVENT_TABLE,
    PLD_SPLASH_STATE_TABLE,
    PLD_STATES,
)

if TYPE_CHECKING:
    from .specs import PldFlashBridgeComponentSpec


def _build_flash_bridge_source(
    component: PldFlashBridgeComponentSpec,
) -> dict[str, Any]:
    if component.source_family_domain == "outer_wrapper":
        source_directory = (
            PLD_OUTER_PACKAGE_ROOT + "/" + "/".join(component.source_segments)
        )
        return {
            "family_domain": component.source_family_domain,
            "source_object": "source descriptor + 0x00",
            "directory": source_directory,
            "kind": component.source_kind,
            "resolved_path_expression": (
                source_directory
                if component.source_kind == "directory_tree"
                else f"{source_directory}/<first ordinary file>"
            ),
        }
    if component.source_family_domain == "installed_family":
        if component.source_storage_selector != 1:
            raise AppImageError("SPLASH source must use storage selector 1")
        source_directory = "/{installed_bot_family}/" + "/".join(
            component.source_segments
        )
        return {
            "family_domain": component.source_family_domain,
            "source_object": component.source_storage_selector,
            "path_selector": "0x20",
            "directory": source_directory,
            "kind": component.source_kind,
            "directory_number_getter_address": hex32(0x082C83EC),
            "resolved_path_expression": f"{source_directory}/<first ordinary file>",
        }
    raise AppImageError(
        f"unsupported flash source domain: {component.source_family_domain}"
    )


def _build_flash_bridge_destination_and_ops(
    component: PldFlashBridgeComponentSpec,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if component.identifier == "SKIN":
        destination = {
            "storage_selector": 1,
            "temporary_selector": "0x57",
            "temporary_path": "/{candidate_bot_family}/SKIN_TMP",
            "active_selector": "0x1e",
            "active_path": "/{candidate_bot_family}/SKIN",
            "x2e_temporary_path": "/X2E/SKIN_TMP",
            "x2e_active_path": "/X2E/SKIN",
        }
        operations = [
            {
                "id": "remove_existing_tree",
                "region_ids": [
                    "pld_skin_destination_cleanup",
                    "staging_replace_path_wrapper",
                    "staging_recursive_remove",
                ],
            },
            {
                "id": "copy_source_tree_to_temporary",
                "region_ids": [
                    "pld_skin_copy_and_promote",
                    "staging_directory_copy_wrapper",
                    "staging_recursive_directory_copy",
                ],
            },
            {
                "id": "promote_temporary_tree",
                "region_ids": [
                    "pld_skin_copy_and_promote",
                    "staging_replace_path_wrapper",
                ],
            },
        ]
        return destination, operations
    if component.identifier == "BOT":
        destination = {
            "storage_selector": 1,
            "directory_selector": "0x0f",
            "directory_path": "/{candidate_bot_family}/BOT",
            "active_selector": "0x09",
            "active_path": "/{candidate_bot_family}/BOT/BOT.BIN",
            "x2e_active_path": "/X2E/BOT/BOT.BIN",
        }
        operations = [
            {
                "id": "copy_source_to_candidate_boot",
                "region_ids": ["pld_boot_source_probe"],
            },
            {
                "id": "validate_candidate_boot_container",
                "region_ids": ["pld_boot_container_checksum"],
            },
            {
                "id": "enter_boot_flash_decision",
                "region_ids": ["pld_boot_flash_decision"],
            },
        ]
        return destination, operations
    destination = {
        "read_buffer": "source descriptor + 0x08",
        "read_capacity": "source descriptor + 0x0c",
        "next_state_machine": PLD_SPLASH_STATE_TABLE.identifier,
    }
    operations = [
        {
            "id": "read_installed_family_splash",
            "region_ids": ["pld_splash_source_probe"],
        },
        {
            "id": "enter_splash_flash_decision",
            "region_ids": ["pld_splash_flash_decision"],
        },
    ]
    return destination, operations


def verify_pld_flash_source_to_destination_bridge(
    data: bytes,
    mapping: AddressMap,
    verified_strings: list[dict[str, Any]],
) -> dict[str, Any]:
    literals = [
        verify_literal(data, mapping, spec) for spec in FLASH_SOURCE_BRIDGE_LITERALS
    ]
    event_tables = [
        verify_u32_table(data, mapping, component.event_table)
        for component in PLD_FLASH_SOURCE_BRIDGE_COMPONENTS
    ]
    state_tables = [
        verify_u32_table(data, mapping, component.state_table)
        for component in PLD_FLASH_SOURCE_BRIDGE_COMPONENTS
    ]
    if any(
        component.event_table.values[0] != 0x082DE528
        for component in PLD_FLASH_SOURCE_BRIDGE_COMPONENTS
    ):
        raise AppImageError("SKIN, BOT, and SPLASH do not share the component entry")
    if PLD_SKIN_EVENT_TABLE.values != PLD_BOOT_EVENT_TABLE.values:
        raise AppImageError("SKIN and BOT event tables are not identical")
    if PLD_SPLASH_EVENT_TABLE.values[2] != 0x082DEAA8:
        raise AppImageError(
            "SPLASH event table does not retain its special third handler"
        )

    string_ids = {record["id"] for record in verified_strings}
    expected_string_ids = {
        "boot_directory",
        "boot_active",
        "splash_directory",
        "splash_type_prefix",
        "splash_type_format",
    }
    if string_ids != expected_string_ids:
        raise AppImageError(f"flash bridge string set mismatch: {sorted(string_ids)}")

    components = []
    for component, event_table, state_table in zip(
        PLD_FLASH_SOURCE_BRIDGE_COMPONENTS,
        event_tables,
        state_tables,
        strict=True,
    ):
        try:
            state = PLD_STATES[component.state_id]
        except IndexError as error:
            raise AppImageError(
                f"missing PLD state {component.state_id} for {component.identifier}"
            ) from error
        expected_state_identifier = {
            "BOT": "boot",
        }.get(component.identifier, component.identifier.lower())
        if (
            state.identifier != expected_state_identifier
            or state.component_id != component.component_id
        ):
            raise AppImageError(
                f"PLD flash bridge mismatch for {component.identifier}: "
                f"state {component.state_id}, component {component.component_id}"
            )

        source = _build_flash_bridge_source(component)
        destination, operations = _build_flash_bridge_destination_and_ops(component)

        components.append(
            {
                "id": component.identifier,
                "state_id": component.state_id,
                "component_id": component.component_id,
                "entry_handler_address": hex32(component.event_table.values[0]),
                "event_table": event_table,
                "state_table": state_table,
                "source": source,
                "destination": destination,
                "operations": operations,
            }
        )

    return {
        "component_entry_region_id": "pld_standard_component_entry",
        "common_entry_handler_address": hex32(0x082DE528),
        "event_tables": event_tables,
        "state_tables": state_tables,
        "components": components,
        "cross_family_same_pass_observation": {
            "candidate_family_buffer": hex32(CANDIDATE_BOOT_FAMILY_BUFFER),
            "installed_family_buffer": hex32(INSTALLED_BOOT_FAMILY_BUFFER),
            "candidate_targets": [
                "/{candidate_bot_family}/SKIN",
                "/{candidate_bot_family}/BOT/BOT.BIN",
            ],
            "installed_source": (
                "/{installed_bot_family}/SKIN/SPLASH/TYPE<n>/<first ordinary file>"
            ),
            "candidate_and_installed_domains_are_distinct": True,
        },
        "verified_literals": literals,
        "verified_strings": verified_strings,
        "boundary": (
            "The exact current pass stages SKIN and BOT below the candidate BOT family, "
            "but selects SPLASH from the installed-family SKIN tree on storage selector 1. "
            "This does not establish a post-restart second pass or prove that candidate-family "
            "SPLASH resources are flashed during the cross-family pass."
        ),
    }


def verify_pld_source_to_destination_bridge(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    literals = [verify_literal(data, mapping, spec) for spec in SOURCE_BRIDGE_LITERALS]
    event_tables = verify_u32_table(data, mapping, PLD_APP_DSP_XTP_EVENT_TABLES)
    handlers_per_component = 9
    common_handlers = PLD_APP_DSP_XTP_EVENT_TABLES.values[:handlers_per_component]
    for index in range(3):
        start = index * handlers_per_component
        end = start + handlers_per_component
        if PLD_APP_DSP_XTP_EVENT_TABLES.values[start:end] != common_handlers:
            raise AppImageError("APP, DSP, and XTP event tables are not identical")

    staged_by_id = {component.identifier: component for component in STAGED_COMPONENTS}
    components: list[dict[str, Any]] = []
    x2e_destination_paths: list[str] = []
    for index, bridge in enumerate(PLD_SOURCE_BRIDGE_COMPONENTS):
        try:
            staged = staged_by_id[bridge.identifier]
            state = PLD_STATES[bridge.state_id]
        except (KeyError, IndexError) as error:
            raise AppImageError(
                f"incomplete source bridge for {bridge.identifier}"
            ) from error
        if (
            state.identifier != bridge.identifier.lower()
            or state.component_id != bridge.component_id
        ):
            raise AppImageError(
                f"PLD state/component mismatch for {bridge.identifier}: "
                f"state {bridge.state_id}, component {bridge.component_id}"
            )
        if staged.component_id != bridge.component_id:
            raise AppImageError(
                f"staged component mismatch for {bridge.identifier}: "
                f"expected {bridge.component_id}, got {staged.component_id}"
            )

        if bridge.source_kind == "selected_candidate_record_path":
            source = {
                "kind": bridge.source_kind,
                "record_path_offset": hex_offset(DIRECTORY_PATH_OFFSET),
                "copied_verbatim_to_buffer": hex32(PLD_CANDIDATE_PATH_BUFFER),
                "resolved_path_expression": ("selected_candidate_record.fpass"),
                "x2j_wrapper_expression": "ZZPROG/X2J/APP/<selected APP file>",
            }
        elif bridge.source_kind == "first_ordinary_file":
            if bridge.source_directory is None:
                raise AppImageError(f"source directory missing for {bridge.identifier}")
            source_directory = f"{PLD_OUTER_PACKAGE_ROOT}/{bridge.source_directory}"
            source = {
                "kind": bridge.source_kind,
                "directory": source_directory,
                "resolver_region_id": "pld_source_file_path_resolver",
                "enumerator_region_id": "pld_source_file_enumerator",
                "ordinary_file_condition": "enumeration metadata word 0 equals zero",
                "resolved_path_expression": f"{source_directory}/<first ordinary file>",
            }
        else:
            raise AppImageError(
                f"unsupported source bridge kind for {bridge.identifier}: "
                f"{bridge.source_kind}"
            )

        destination_segments = (staged.directory, staged.temporary)
        x2e_example_path = family_logical_path("X2E", destination_segments)
        x2e_destination_paths.append(x2e_example_path)
        components.append(
            {
                "id": bridge.identifier,
                "state_id": bridge.state_id,
                "component_id": bridge.component_id,
                "event_table_address": hex32(
                    PLD_APP_DSP_XTP_EVENT_TABLES.address
                    + index * handlers_per_component * 4
                ),
                "entry_handler_address": hex32(common_handlers[0]),
                "source": source,
                "destination": {
                    "storage_selector": 1,
                    "path_selector": f"0x{bridge.destination_selector:02x}",
                    "path_template": "/{candidate_bot_family}/"
                    + "/".join(destination_segments),
                    "x2e_example_path": x2e_example_path,
                },
            }
        )

    return {
        "session_context": {
            "initializer_region_id": "loading_session_initializer",
            "operator_source_root": PLD_OUTER_PACKAGE_ROOT,
            "message_inputs": [
                {
                    "message_offset": "0x10",
                    "destination": "source descriptor + 0x00",
                    "value": "source object",
                },
                {
                    "message_offset": "0x14",
                    "destination": hex32(PLD_SOURCE_ROOT_BUFFER),
                    "value": "outer source root copied as a C string",
                },
                {
                    "message_offset": "0x18",
                    "destination": hex32(PLD_CANDIDATE_PATH_BUFFER),
                    "value": (
                        "candidate record path at record offset 0 copied as a C string"
                    ),
                },
            ],
            "work_buffer_allocation_bytes": PLD_WORK_BUFFER_SIZE,
        },
        "source_descriptor": {
            "address": hex32(PLD_SOURCE_DESCRIPTOR_ADDRESS),
            "size_bytes": 16,
            "fields": [
                {
                    "offset": "0x00",
                    "value": "source object from SYS_Load message + 0x10",
                },
                {
                    "offset": "0x04",
                    "value": "resolved component source-path pointer",
                },
                {
                    "offset": "0x08",
                    "value": "allocated work-buffer pointer",
                },
                {
                    "offset": "0x0c",
                    "value": "work-buffer size",
                },
            ],
            "source_path_buffer": hex32(PLD_SOURCE_PATH_BUFFER),
        },
        "component_dispatch": {
            "component_entry_region_id": "pld_standard_component_entry",
            "component_id_mapper_region_id": "pld_component_id_mapper",
            "execute_request_sender_region_id": "pld_execute_request_sender",
            "message_type": f"0x{PLD_COMPONENT_EXECUTE_MESSAGE:04x}",
            "destination_task": "PLD_Exe",
            "event_tables": event_tables,
            "handlers_per_component": handlers_per_component,
            "common_entry_handler_address": hex32(common_handlers[0]),
        },
        "components": components,
        "candidate_copy": {
            "handler_region_id": "staged_copy_candidate_to_temporary",
            "copy_wrapper_region_id": "staging_copy_file_wrapper",
            "source_arguments": [
                "source descriptor + 0x00: source object",
                "source descriptor + 0x04: resolved source path",
            ],
            "destination_storage_selector": 1,
            "destination_path_source": (
                "candidate BOT family plus component-specific temporary selector"
            ),
            "work_buffer_arguments": [
                "source descriptor + 0x08: work-buffer pointer",
                "source descriptor + 0x0c: work-buffer size",
            ],
            "post_copy_checksum": True,
        },
        "cross_family_x2e_example": {
            "outer_package_root": PLD_OUTER_PACKAGE_ROOT,
            "candidate_bot_family": "X2E",
            "destination_paths": x2e_destination_paths,
        },
        "verified_literals": literals,
        "boundary": (
            "The stock source and destination domains are independent: the ordinary operator "
            "route remains under /ZZPROG/X2J, while APP, DSP, and XTP temporary files are "
            "built under the candidate BOT family. This proves the native cross-family "
            "transfer mechanism, not compatibility of a foreign APP, configuration, language "
            "set, BOT, or peripheral payload with the owned unit."
        ),
    }


def verify_staged_update_contract(
    data: bytes,
    mapping: AddressMap,
    strings_by_category: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    literals = [verify_literal(data, mapping, spec) for spec in STAGING_LITERALS]
    journal_literals = [
        verify_literal(data, mapping, spec) for spec in LOADING_JOURNAL_LITERALS
    ]
    handler_table = verify_u32_table(data, mapping, STAGED_HANDLER_TABLE)
    interruption_states = simulate_staged_file_transitions()
    final_files = interruption_states[-1]["files"]
    if final_files != {"active": "candidate", "backup": "candidate"}:
        raise AppImageError(f"unexpected staged-update final state: {final_files}")

    steps = []
    for index, (operation, handler) in enumerate(
        zip(STAGED_OPERATIONS, STAGED_HANDLER_TABLE.values, strict=True)
    ):
        steps.append(
            {
                "index": index,
                "id": operation.identifier,
                "handler_address": hex32(handler),
                "operation": operation.operation,
                "source": operation.source,
                "destination": operation.destination,
                "checksum_after_copy": operation.checksum_after_copy,
                "error_propagated_to_dispatcher": operation.error_propagated,
            }
        )

    status_fields = [
        {
            "id": field.identifier,
            "component_ids": list(field.component_ids),
            "offset": hex_offset(field.offset),
            "width_bytes": 4,
        }
        for field in LOADING_JOURNAL_STATUS_FIELDS
    ]

    return {
        "flash_source_to_destination_bridge": (
            verify_pld_flash_source_to_destination_bridge(
                data,
                mapping,
                strings_by_category["flash_bridge"],
            )
        ),
        "source_to_destination_bridge": verify_pld_source_to_destination_bridge(
            data,
            mapping,
        ),
        "components": [
            {
                "id": component.identifier,
                "component_id": component.component_id,
                "directory": component.directory,
                "active": component.active,
                "backup": component.backup,
                "temporary": component.temporary,
            }
            for component in STAGED_COMPONENTS
        ],
        "dispatcher": {
            "address": hex32(0x082DFF04),
            "start_index_getter": hex32(0x082DFF6C),
            "start_index": 0,
            "handler_table": handler_table,
            "stop_condition": "first nonzero handler result",
        },
        "file_sequence": {
            "steps": steps,
            "directory_precondition": (
                "Step 0 creates the selected component directory before removing backup."
            ),
            "candidate_validation": (
                "Step 1 performs the only post-copy checksum validation and removes the "
                "temporary file when validation fails."
            ),
            "error_handling": (
                "Only step 1 returns a file-copy or checksum failure to the dispatcher. "
                "The reviewed remove, rename, and final backup-copy handlers return zero "
                "without propagating their underlying file-operation result."
            ),
            "normal_completion": final_files,
        },
        "journal": {
            "path": LOADING_JOURNAL_PATH,
            "size_bytes": LOADING_JOURNAL_SIZE,
            "creation": {
                "handler_address": hex32(0x082DB2E0),
                "open_mode": 4,
                "initial_action": "open and close the absolute journal path",
            },
            "removal_handler_address": hex32(0x082DB310),
            "family_fields": [
                {
                    "id": "installed_family",
                    "offset": hex_offset(0x00),
                    "slot_size_bytes": LOADING_JOURNAL_FAMILY_SLOT_SIZE,
                    "copied_bytes": BOOT_FAMILY_SIZE,
                },
                {
                    "id": "candidate_family",
                    "offset": hex_offset(0x04),
                    "slot_size_bytes": LOADING_JOURNAL_FAMILY_SLOT_SIZE,
                    "copied_bytes": BOOT_FAMILY_SIZE,
                },
            ],
            "status_fields": status_fields,
            "status_values": {
                "INIT": LOADING_STATUS_INIT,
                "LOAD": LOADING_STATUS_LOAD,
                "OK": LOADING_STATUS_OK,
                "ERROR": LOADING_STATUS_ERROR,
                "SKIP": LOADING_STATUS_SKIP,
            },
            "status_writer_address": hex32(0x082DB470),
            "component_result_writer_address": hex32(0x082DE302),
            "substep_index_field": None,
            "write_granularity": (
                "component status; the eight APP/DSP/XTP file handlers do not write a "
                "per-rename checkpoint"
            ),
            "verified_literals": journal_literals,
        },
        "interruption_model": {
            "states": interruption_states,
            "completed_step_counts_without_active_file": [
                state["completed_steps"]
                for state in interruption_states
                if not state["active_present"]
            ],
            "previous_version_present_through_completed_steps": max(
                state["completed_steps"]
                for state in interruption_states
                if state["installed_version_present"]
            ),
            "final_previous_version_present": interruption_states[-1][
                "installed_version_present"
            ],
            "boundary": (
                "The model executes the exact successful file sequence only. After handler "
                "index 3, with four steps complete, there is no active filename: candidate is "
                "backup and the previous version is temporary. The APP code does not expose "
                "a per-step journal checkpoint. The separately reviewed European BOT selector "
                "resolves this state by selecting APP.TMP, but no target X2J BOT image is "
                "available to establish the same behavior on the owned unit."
            ),
        },
        "verified_literals": literals,
        "boundary": (
            "Normal completion leaves active and backup as copies of the candidate and removes "
            "the installed version. APP.BAK is therefore not a durable previous-release rollback "
            "after completion. European BOT evidence establishes deterministic interruption "
            "recovery, and the APP restart contract establishes completion-media restart and "
            "the final transfer to BOT offset 0x30. The missing X2J BOT remains a hardware-safety "
            "boundary."
        ),
    }

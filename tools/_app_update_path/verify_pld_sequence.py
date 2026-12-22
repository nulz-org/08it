"""Contract verifiers for PLD peripheral routing and component sequences."""

from __future__ import annotations

from typing import Any

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
)

from .constants import (
    PLD_CONTAINER_MAXIMUM_SEGMENTS,
    PLD_CONTAINER_MINIMUM_SEGMENTS,
    PLD_CONTAINER_SEGMENT_COUNT_OFFSET,
    PLD_CONTAINER_SEGMENT_OFFSET_FIELD,
    PLD_CONTAINER_SEGMENT_RECORD_BYTES,
    PLD_CONTAINER_SEGMENT_SIZE_FIELD,
    PLD_CONTAINER_SEGMENT_TABLE_OFFSET,
    PLD_ENUMERATION_BUFFER_BYTES,
    PLD_LOGICAL_PATH_CAPACITY_BYTES,
)
from .models_package import (
    pld_logical_path,
    pld_trailing_checksum_observation,
)
from .models_state import (
    pld_app_dsp_xtp_missing_result,
    pld_component_missing_action,
    pld_component_missing_policy,
    pld_component_result_action,
    pld_component_selected_modes,
    pld_expanded_state_ids,
)
from .primitives import (
    verify_literal,
    verify_pld_mode_sequences,
    verify_pld_state_table,
    verify_u32_table,
)
from .regions import REGIONS
from .tables_pld_components import (
    PLD_ADDITIONAL_SOURCE_FAILURE_OUTCOMES,
    PLD_CLASSIFIED_STATE_TABLES,
    PLD_CONTROL_COMPONENTS,
    PLD_MISSING_SOURCE_POLICIES,
)
from .tables_pld_sequences import (
    PLD_FLASH_MODE_DIRECTORY,
    PLD_FLASH_MODE_SEQUENCES,
    PLD_MAIN_MODE_DIRECTORY,
    PLD_MAIN_MODE_SEQUENCES,
    PLD_NAVI_MODE_DIRECTORY,
    PLD_NAVI_MODE_SEQUENCES,
    PLD_PATH_SELECTORS,
    PLD_PERIPHERAL_COMPONENTS,
    PLD_SEQUENCE_LITERALS,
)
from .tables_pld_states import (
    PLD_APP_DSP_XTP_STATE_TABLE,
    PLD_STATES,
)


def verify_pld_peripheral_contract(
    _data: bytes,
    mapping: AddressMap,
    strings_by_category: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    selectors = []
    seen_selectors: set[int] = set()
    for spec in PLD_PATH_SELECTORS:
        if spec.selector in seen_selectors:
            raise AppImageError(f"duplicate PLD path selector: 0x{spec.selector:02x}")
        seen_selectors.add(spec.selector)
        selectors.append(
            {
                "selector": f"0x{spec.selector:02x}",
                "id": spec.identifier,
                "case_address": hex32(spec.case_address),
                "case_file_offset": hex_offset(
                    mapping.address_to_offset(spec.case_address, 2)
                ),
                "logical_path": pld_logical_path(spec.selector, "X2J"),
                "path_template": "/{candidate_bot_family}"
                + "".join(f"/{segment}" for segment in spec.segments),
                "family_relative_segments": list(spec.segments),
            }
        )
    if seen_selectors != set(range(0x11, 0x1E)):
        raise AppImageError("PLD path selector coverage must be exactly 0x11..0x1d")

    expected_path_strings = {
        "%s/%s",
        "%s/%s/%s",
        "%s/%s/%s/%s",
        "ECU_UP",
        "AUDIO",
        "PROG",
        "EQU",
        "HDRADIO",
        "XMRADIO",
        "DISP",
        "DTV",
        "DATA",
        "SUB_CPU",
        "DVD_MEC",
        "BTFW",
    }
    observed_path_strings = {
        record["text"] for record in strings_by_category["pld_path"]
    }
    if observed_path_strings != expected_path_strings:
        raise AppImageError("PLD path-builder string set mismatch")

    region_ids = {spec.identifier for spec in REGIONS}
    required_region_ids = {
        "staging_path_builder",
        "pld_source_file_enumerator",
        "pld_peripheral_descriptor_file_lookup",
        "pld_peripheral_descriptor_iterator",
        "pld_checksum_accumulator",
        "pld_checksum_validator",
        "pld_display_unit_id_gate",
    }
    components = []
    for spec in PLD_PERIPHERAL_COMPONENTS:
        required_region_ids.update(
            {spec.constructor_region_id, spec.validator_region_id}
        )
        if spec.version_gate_region_id is not None:
            required_region_ids.add(spec.version_gate_region_id)
        components.append(
            {
                "component_id": spec.component_id,
                "id": spec.identifier,
                "path_selector": f"0x{spec.path_selector:02x}",
                "logical_path": pld_logical_path(spec.path_selector, "X2J"),
                "constructor_region_id": spec.constructor_region_id,
                "container_validator_region_id": spec.validator_region_id,
                "selector_byte": f"0x{spec.selector_byte:02x}",
                "protocol_selector": (
                    None
                    if spec.protocol_selector is None
                    else f"0x{spec.protocol_selector:02x}"
                ),
                "preconditions": list(spec.preconditions),
                "version_policy": spec.version_policy,
                "version_gate_region_id": spec.version_gate_region_id,
            }
        )
    missing_regions = sorted(required_region_ids - region_ids)
    if missing_regions:
        raise AppImageError(
            f"PLD peripheral contract lacks regions: {', '.join(missing_regions)}"
        )
    if [spec.component_id for spec in PLD_PERIPHERAL_COMPONENTS] != list(range(10, 18)):
        raise AppImageError("PLD peripheral component coverage must be exactly 10..17")

    checksum_fixture = bytes.fromhex("00000001ffffffff")
    fixture_observation = pld_trailing_checksum_observation(checksum_fixture)
    if not fixture_observation["valid"]:
        raise AppImageError(
            "PLD checksum fixture does not satisfy the recovered algorithm"
        )

    return {
        "logical_path_builder": {
            "region_id": "staging_path_builder",
            "family_source_address": hex32(0x0A683AD0),
            "family_source_role": (
                "three-byte candidate BOT family populated before normal or "
                "cross-family mode selection"
            ),
            "selectors": selectors,
            "verified_strings": strings_by_category["pld_path"],
        },
        "source_enumeration": {
            "enumerator_region_id": "pld_source_file_enumerator",
            "descriptor_lookup_region_id": "pld_peripheral_descriptor_file_lookup",
            "descriptor_iterator_region_id": "pld_peripheral_descriptor_iterator",
            "manual_backend_selector": 4,
            "manual_enumeration_buffer_bytes": PLD_ENUMERATION_BUFFER_BYTES,
            "manual_composite_length_rule": (
                "directory byte length + entry byte length + 4 must be <= 304"
            ),
            "ignored_directory_entries": [".", ".."],
            "descriptor_path_capacity_bytes": PLD_LOGICAL_PATH_CAPACITY_BYTES,
            "iterator_maximum_index": 0x7FFFFFFE,
            "termination": "stop after a successful lookup clears the continuation flag",
            "other_backend": "delegate to the storage abstraction with operation class 7",
        },
        "components": components,
        "container": {
            "captured_identity_prefix_bytes": 8,
            "segment_count_file_offset": hex_offset(PLD_CONTAINER_SEGMENT_COUNT_OFFSET),
            "segment_count_range": [
                PLD_CONTAINER_MINIMUM_SEGMENTS,
                PLD_CONTAINER_MAXIMUM_SEGMENTS,
            ],
            "segment_table_file_offset": hex_offset(PLD_CONTAINER_SEGMENT_TABLE_OFFSET),
            "segment_record_size_bytes": PLD_CONTAINER_SEGMENT_RECORD_BYTES,
            "segment_offset_field": hex_offset(PLD_CONTAINER_SEGMENT_OFFSET_FIELD),
            "segment_size_field": hex_offset(PLD_CONTAINER_SEGMENT_SIZE_FIELD),
            "declared_payload_size": "sum of all segment size fields",
            "checksum": {
                "accumulator_region_id": "pld_checksum_accumulator",
                "validator_region_id": "pld_checksum_validator",
                "word_byte_order": "big-endian",
                "word_size_bytes": 4,
                "carry_rule": "add end-around carry after each 32-bit word",
                "stored_word_location": "final 4 bytes",
                "acceptance_rule": "(prefix_sum + stored_big_endian_word) mod 2^32 == 0",
                "fixture": fixture_observation,
            },
        },
        "verified_region_ids": sorted(required_region_ids),
        "boundary": (
            "The logical paths, enumeration rules, common container layout, checksum, unit "
            "preconditions, and pre-upload version policies are exact for the owned X2J APP. "
            "The APP evidence does not prove that an arbitrary file with this shape is safe for "
            "a target peripheral, nor does it replace component-specific protocol validation."
        ),
    }


def _decode_classified_state_tables() -> list[dict[str, Any]]:
    dispatch_result_names = {
        0: "continue",
        1: "wait_for_async_event",
        2: "component_success",
        3: "component_error",
    }
    decoded_state_tables = []
    for spec in PLD_CLASSIFIED_STATE_TABLES:
        if len(spec.values) % 3 != 0:
            raise AppImageError(
                f"PLD state table {spec.identifier} is not triplet-aligned"
            )
        entries = []
        for substate in range(len(spec.values) // 3):
            handler, progress, dispatch_result = spec.values[
                substate * 3 : substate * 3 + 3
            ]
            if dispatch_result not in dispatch_result_names:
                raise AppImageError(
                    f"unknown PLD dispatch result {dispatch_result} in {spec.identifier}"
                )
            entries.append(
                {
                    "substate": substate,
                    "handler_address": None if handler == 0 else hex32(handler),
                    "progress_value": progress,
                    "dispatch_result": dispatch_result,
                    "dispatch_action": dispatch_result_names[dispatch_result],
                }
            )
        decoded_state_tables.append(
            {
                "id": spec.identifier,
                "address": hex32(spec.address),
                "entries": entries,
            }
        )
    return decoded_state_tables


def _build_expanded_modes(
    expected_expanded: dict[int, tuple[int, ...]],
) -> list[dict[str, Any]]:
    expanded_modes = []
    for mode, expected in expected_expanded.items():
        actual = pld_expanded_state_ids(mode)
        if actual != expected:
            raise AppImageError(
                f"unexpected expanded PLD mode {mode}: expected {expected}, got {actual}"
            )
        components = [
            PLD_STATES[state_id].component_id
            for state_id in actual
            if PLD_STATES[state_id].component_id is not None
        ]
        expanded_modes.append(
            {
                "mode": mode,
                "state_ids": list(actual),
                "states": [PLD_STATES[state_id].identifier for state_id in actual],
                "component_ids": components,
            }
        )
    return expanded_modes


def _build_missing_source_policies(
    region_by_id: dict[str, Any],
) -> list[dict[str, Any]]:
    missing_source_policies = []
    for policy in PLD_MISSING_SOURCE_POLICIES:
        if policy.state_table.values[0] != policy.source_handler_address:
            raise AppImageError(
                f"PLD source handler mismatch in {policy.state_table.identifier}"
            )
        source_region = region_by_id.get(policy.source_region_id)
        if (
            source_region is None
            or source_region.address != policy.source_handler_address
        ):
            raise AppImageError(
                f"PLD source region mismatch for component {policy.identifier}"
            )
        for support_region_id in policy.support_region_ids:
            if support_region_id not in region_by_id:
                raise AppImageError(
                    f"missing PLD support region {support_region_id} for {policy.identifier}"
                )
        selected_modes = pld_component_selected_modes(policy.component_id)
        actions = {
            str(mode): pld_component_missing_action(policy.component_id, mode)
            for mode in selected_modes
        }
        missing_source_policies.append(
            {
                "component_id": policy.component_id,
                "id": policy.identifier,
                "state_table_id": policy.state_table.identifier,
                "source_region_id": policy.source_region_id,
                "support_region_ids": list(policy.support_region_ids),
                "source_handler_address": hex32(policy.source_handler_address),
                "missing_condition": policy.missing_condition,
                "missing_result_code": policy.missing_result_code,
                "missing_next_substate": policy.missing_next_substate,
                "selected_modes": list(selected_modes),
                "actions": actions,
                "requirements": {
                    mode: "required" if action == "error" else "optional"
                    for mode, action in actions.items()
                },
            }
        )
    return missing_source_policies


def _build_additional_source_failure_outcomes() -> list[dict[str, Any]]:
    additional_source_failure_outcomes = []
    for outcome in PLD_ADDITIONAL_SOURCE_FAILURE_OUTCOMES:
        policy = pld_component_missing_policy(outcome.component_id)
        if policy.source_handler_address != outcome.source_handler_address:
            raise AppImageError(
                f"PLD additional source outcome mismatch for {outcome.identifier}"
            )
        selected_modes = pld_component_selected_modes(outcome.component_id)
        additional_source_failure_outcomes.append(
            {
                "component_id": outcome.component_id,
                "id": outcome.identifier,
                "source_handler_address": hex32(outcome.source_handler_address),
                "condition": outcome.condition,
                "result_code": outcome.result_code,
                "next_substate": outcome.next_substate,
                "selected_modes": list(selected_modes),
                "actions": {
                    str(mode): pld_component_result_action(mode, outcome.result_code)
                    for mode in selected_modes
                },
            }
        )
    return additional_source_failure_outcomes


def _build_control_components(
    region_by_id: dict[str, Any],
) -> list[dict[str, Any]]:
    control_components = []
    for component in PLD_CONTROL_COMPONENTS:
        if component.state_table.values[0] != component.entry_handler_address:
            raise AppImageError(
                f"PLD control entry mismatch for component {component.identifier}"
            )
        entry_region = region_by_id.get(component.entry_region_id)
        if (
            entry_region is None
            or entry_region.address != component.entry_handler_address
        ):
            raise AppImageError(
                f"PLD control region mismatch for component {component.identifier}"
            )
        control_components.append(
            {
                "component_id": component.component_id,
                "id": component.identifier,
                "state_table_id": component.state_table.identifier,
                "entry_region_id": component.entry_region_id,
                "entry_handler_address": hex32(component.entry_handler_address),
                "role": component.role,
                "selected_modes": list(
                    pld_component_selected_modes(component.component_id)
                ),
                "package_source_probe": False,
            }
        )
    return control_components


def _build_classified_requirements() -> tuple[
    list[dict[str, Any]], dict[int, dict[str, Any]]
]:
    classified_requirements: list[dict[str, Any]] = []
    requirement_by_mode: dict[int, dict[str, Any]] = {}
    for mode in range(len(PLD_MAIN_MODE_SEQUENCES)):
        required: list[str] = []
        optional: list[str] = []
        for policy in PLD_MISSING_SOURCE_POLICIES:
            if mode not in pld_component_selected_modes(policy.component_id):
                continue
            action = pld_component_missing_action(policy.component_id, mode)
            (optional if action == "skip" else required).append(policy.identifier)
        entry: dict[str, Any] = {
            "mode": mode,
            "required_when_scheduled": required,
            "optional_when_absent": optional,
        }
        classified_requirements.append(entry)
        requirement_by_mode[mode] = entry
    if requirement_by_mode[0]["required_when_scheduled"] != ["APP"]:
        raise AppImageError("unexpected classified requirements for PLD mode 0")
    if requirement_by_mode[2] != {
        **requirement_by_mode[0],
        "mode": 2,
    }:
        raise AppImageError("full PLD modes 0 and 2 have different requirements")
    if requirement_by_mode[5]["required_when_scheduled"] != ["SPLASH_ONLY"]:
        raise AppImageError("unexpected classified requirements for PLD mode 5")
    return classified_requirements, requirement_by_mode


def verify_pld_component_sequence_contract(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    literals = [verify_literal(data, mapping, spec) for spec in PLD_SEQUENCE_LITERALS]
    state_table = verify_pld_state_table(data, mapping)
    classified_state_tables = [
        verify_u32_table(data, mapping, table) for table in PLD_CLASSIFIED_STATE_TABLES
    ]
    classified_table_by_id = {table["id"]: table for table in classified_state_tables}
    decoded_state_tables = _decode_classified_state_tables()
    app_state_table = classified_table_by_id[PLD_APP_DSP_XTP_STATE_TABLE.identifier]
    flash = verify_pld_mode_sequences(
        data,
        mapping,
        PLD_FLASH_MODE_DIRECTORY,
        PLD_FLASH_MODE_SEQUENCES,
    )
    navi = verify_pld_mode_sequences(
        data,
        mapping,
        PLD_NAVI_MODE_DIRECTORY,
        PLD_NAVI_MODE_SEQUENCES,
    )
    main = verify_pld_mode_sequences(
        data,
        mapping,
        PLD_MAIN_MODE_DIRECTORY,
        PLD_MAIN_MODE_SEQUENCES,
    )

    expected_expanded = {
        0: (3, 5, 6, 7, *range(10, 24), 24, 25),
        1: tuple(range(13, 23)),
        2: (3, *range(10, 24), 5, 6, 7, 24, 25),
        3: (6, 7, *range(13, 23)),
        4: (13, 22),
        5: (8,),
    }
    expanded_modes = _build_expanded_modes(expected_expanded)

    substate_names = (
        "source_probe",
        "candidate_validation",
        "staged_file_sequence",
        "completion",
        "terminal_success",
        "terminal_error",
        "state_6",
    )
    terminal_names = {0: "continue", 2: "success", 3: "error"}
    substates = []
    for index, identifier in enumerate(substate_names):
        handler, progress, terminal = PLD_APP_DSP_XTP_STATE_TABLE.values[
            index * 3 : index * 3 + 3
        ]
        substates.append(
            {
                "index": index,
                "id": identifier,
                "handler_address": None if handler == 0 else hex32(handler),
                "progress_percent": progress,
                "terminal_class": terminal,
                "terminal_action": terminal_names[terminal],
            }
        )

    missing_components = []
    for component_id, identifier in ((6, "APP"), (7, "DSP"), (8, "XTP")):
        result_code = pld_app_dsp_xtp_missing_result(component_id)
        actions = {
            str(mode): pld_component_result_action(mode, result_code) for mode in (0, 2)
        }
        missing_components.append(
            {
                "component_id": component_id,
                "id": identifier,
                "result_code": result_code,
                "selected_modes": [0, 2],
                "actions": actions,
                "journal_status": "ERROR" if result_code == 1 else "SKIP",
            }
        )

    region_by_id = {region.identifier: region for region in REGIONS}
    missing_source_policies = _build_missing_source_policies(region_by_id)
    additional_source_failure_outcomes = _build_additional_source_failure_outcomes()
    control_components = _build_control_components(region_by_id)
    classified_requirements, requirement_by_mode = _build_classified_requirements()

    return {
        "state_model": state_table,
        "component_sequences": {
            "main": main,
            "flash": flash,
            "navi": navi,
            "expanded_modes": expanded_modes,
            "mode_sources": [
                {
                    "mode": 0,
                    "source": "SYS_Load modes 0 or 1, retained after a same-family check",
                },
                {"mode": 1, "source": "SYS_Load mode 2"},
                {
                    "mode": 2,
                    "source": "normal route changed by the cross-family loading check",
                },
                {"mode": 3, "source": "SYS_Load mode 3"},
                {"mode": 4, "source": "SYS_Load mode 4"},
                {"mode": 5, "source": "SYS_Load mode 11"},
            ],
            "normal_mode_0": {
                "main_states": [
                    "before_proc",
                    "flash",
                    "navi",
                    "after_proc",
                    "language",
                ],
                "flash_states": ["skin", "boot", "splash"],
                "navi_states": [
                    PLD_STATES[state_id].identifier for state_id in range(10, 24)
                ],
                "expanded_states": [
                    PLD_STATES[state_id].identifier for state_id in expected_expanded[0]
                ],
            },
            "cross_family_mode_2": {
                "main_states": [
                    "before_proc",
                    "navi",
                    "flash",
                    "after_proc",
                    "language",
                ],
                "ordering_difference": "NAVI precedes FLASH",
            },
        },
        "app_dsp_xtp_substate_machine": {
            "shared_component_ids": [6, 7, 8],
            "table": app_state_table,
            "substates": substates,
            "missing_source_results": missing_components,
            "result_policy": {
                "0": "OK and continue",
                "8 in modes other than 5": "SKIP and continue",
                "all other results": "ERROR and terminate the nested sequence",
            },
            "package_requirement": {
                "APP": "required whenever the full NAVI sequence is selected",
                "DSP": "optional at the shared source-probe boundary",
                "XTP": "optional at the shared source-probe boundary",
            },
        },
        "classified_component_state_machines": {
            "tables": classified_state_tables,
            "decoded_tables": decoded_state_tables,
            "missing_source_policies": missing_source_policies,
            "additional_source_failure_outcomes": additional_source_failure_outcomes,
            "non_source_control_components": control_components,
            "requirements_by_mode": classified_requirements,
            "full_mode_0_and_2": {
                "required_when_scheduled": requirement_by_mode[0][
                    "required_when_scheduled"
                ],
                "optional_when_absent": requirement_by_mode[0]["optional_when_absent"],
            },
            "splash_only_mode_5": {
                "required_when_scheduled": requirement_by_mode[5][
                    "required_when_scheduled"
                ],
                "reason": "result 8 is an error in PLD mode 5",
            },
            "unclassified_component_ids": [],
            "boundary": (
                "The source probes establish absence behavior for every package-bearing PLD "
                "component. LOAD_MODE, BEFORE, ECU_AFTER, and AFTER are control state machines "
                "without package-source probes. The classifications do not prove compatibility, "
                "descriptor contents, or checksum coverage."
            ),
        },
        "verified_literals": literals,
        "boundary": (
            "The tables prove scheduled component order and absence policies for every "
            "package-bearing PLD component. ECU separately treats no-medium as result 1 and "
            "an ordinary source-file open failure as result 8. "
            "Mode 2 intentionally places the full NAVI sequence before FLASH, but that ordering "
            "does not establish compatibility of a foreign APP, BOT, configuration, or language set."
        ),
    }

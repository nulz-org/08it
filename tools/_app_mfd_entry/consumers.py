"""GT-flag UI consumers, INFO kind-7 EcoScore checks, and top-level entry analyzer."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

from tools._app_mfd_entry.primitives import (
    address_offset,
    decode_callback_records,
    decode_i32_matrix,
    decode_signed_word_jump_table,
    decode_u32_list,
    expect_jsr,
    verify_region,
    verify_resource,
)
from tools._app_mfd_entry.routes import (
    verify_console_route,
    verify_hmi_function_route,
    verify_main_dispatcher,
)
from tools._app_mfd_entry.specs import (
    GT_MAPPING,
    GT_TEXT_INPUT_RESOURCES,
    GTR_ELIGIBILITY_FLAG,
    GTR_NON_HEV_PREDICATE,
    INFO_FILTER,
    INFO_KIND7_RESOURCE_ID,
    INFO_KIND7_SHEET_GLOBAL,
    INFO_KIND_DISPATCHER,
    MFD_SHEET_GLOBAL,
    NAVI_ECO_TAIL_RESOURCES,
    NON_GT_MAPPING,
    NON_GT_TEXT_INPUT_RESOURCES,
    REGIONS,
    RESOURCE_OPEN,
    ROUTE_RESOURCES,
    SCHEMA_VERSION,
    ResourceSpec,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AddressMap,
    AppImageError,
    hex32,
    read_u32,
    verify_input,
)
from tools.app_mfd_activation import (
    expect_c_string,
    expect_u16,
    expect_u32,
    verify_pc_long_load,
)

if TYPE_CHECKING:
    from pathlib import Path


def verify_gt_consumers(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    gt_resources = [
        verify_resource(data, mapping, spec) for spec in GT_TEXT_INPUT_RESOURCES
    ]
    non_gt_resources = [
        verify_resource(data, mapping, spec) for spec in NON_GT_TEXT_INPUT_RESOURCES
    ]
    route_resources = [verify_resource(data, mapping, spec) for spec in ROUTE_RESOURCES]

    text_resource_loads = []
    for spec, instruction_address, literal_address in zip(
        NON_GT_TEXT_INPUT_RESOURCES,
        (0x08B01EDE, 0x08B01EE4, 0x08B01EEA, 0x08B01EF0),
        (0x08B02138, 0x08B0213C, 0x08B02140, 0x08B02144),
        strict=True,
    ):
        text_resource_loads.append(
            verify_pc_long_load(
                data,
                mapping,
                instruction_address,
                1,
                literal_address,
                spec.global_address,
                f"non-GT text-input resource {spec.identifier}",
            )
        )
    for spec, instruction_address, literal_address in zip(
        GT_TEXT_INPUT_RESOURCES,
        (0x08B01EF8, 0x08B01EFE, 0x08B01F04, 0x08B01F0A, 0x08B01F10),
        (0x08B02148, 0x08B0214C, 0x08B02150, 0x08B02154, 0x08B02158),
        strict=True,
    ):
        text_resource_loads.append(
            verify_pc_long_load(
                data,
                mapping,
                instruction_address,
                1,
                literal_address,
                spec.global_address,
                f"GT text-input resource {spec.identifier}",
            )
        )

    flag_loads = [
        verify_pc_long_load(
            data,
            mapping,
            0x08B01FC8,
            1,
            0x08B0217C,
            GTR_ELIGIBILITY_FLAG,
            "GT text-input selector flag",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B021BE,
            1,
            0x08B022F4,
            GTR_ELIGIBILITY_FLAG,
            "GT route selector flag",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B0250C,
            1,
            0x08B0261C,
            GTR_ELIGIBILITY_FLAG,
            "GT mapping-table selector flag",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B0257C,
            1,
            0x08B0261C,
            GTR_ELIGIBILITY_FLAG,
            "GT output-list selector flag",
        ),
    ]
    route_loads = [
        verify_pc_long_load(
            data,
            mapping,
            0x08B0219A,
            1,
            0x08B022E0,
            ROUTE_RESOURCES[0].global_address,
            "route-reference IN resource",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B021C8,
            1,
            0x08B022F8,
            ROUTE_RESOURCES[1].global_address,
            "route-reference OUT resource",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B02208,
            1,
            0x08B02304,
            ROUTE_RESOURCES[2].global_address,
            "route-selection scroll resource",
        ),
    ]
    mapping_loads = [
        verify_pc_long_load(
            data,
            mapping,
            0x08B0231E,
            5,
            0x08B02480,
            0x098F0848,
            "four-row text-input mapping",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B0232A,
            5,
            0x08B02488,
            0x098F08F8,
            "five-row GT text-input mapping",
        ),
    ]
    non_gt_mapping = decode_i32_matrix(data, mapping, 0x098F0848, 4, 11)
    gt_mapping = decode_i32_matrix(data, mapping, 0x098F08F8, 5, 11)
    if non_gt_mapping != NON_GT_MAPPING:
        raise AppImageError("four-row text-input mapping mismatch")
    if gt_mapping != GT_MAPPING:
        raise AppImageError("five-row GT text-input mapping mismatch")

    searched_regions = (
        (0x08B01EAC, 0x08B02128),
        (0x08B02184, 0x08B02308),
        (0x08B02308, 0x08B0263C),
    )
    forbidden = struct.pack("<I", MFD_SHEET_GLOBAL)
    for start, end in searched_regions:
        region = data[
            address_offset(mapping, start, end - start) : address_offset(mapping, end)
        ]
        if forbidden in region:
            raise AppImageError(
                "GT UI consumer unexpectedly references the main MFD sheet"
            )

    return {
        "stored_flag": hex32(GTR_ELIGIBILITY_FLAG),
        "direct_consumers": flag_loads,
        "text_input_variant": {
            "resource_loads": text_resource_loads,
            "flag_false_resources": non_gt_resources,
            "flag_true_resources": gt_resources,
        },
        "route_selection_variant": {
            "resource_loads": route_loads,
            "resources": route_resources,
        },
        "mapping_variant": {
            "table_loads": mapping_loads,
            "flag_false_matrix": [list(row) for row in non_gt_mapping],
            "flag_true_matrix": [list(row) for row in gt_mapping],
            "flag_false_rows": 4,
            "flag_true_rows": 5,
            "columns": 11,
            "output_list_offsets": {
                "flag_false": "0x019c",
                "flag_true": "0x01ac",
            },
        },
        "direct_main_mfd_sheet_reference": False,
        "searched_ranges": [
            {"start": hex32(start), "end_exclusive": hex32(end)}
            for start, end in searched_regions
        ],
        "conclusion": (
            "All four stored GT-flag consumers select navigation text-input, "
            "keyboard, route-reference, scroll, or mapping variants. None of "
            "the reviewed consumer ranges directly references the main MFD sheet global."
        ),
    }


def verify_info_kind7(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    list17 = decode_u32_list(data, mapping, 0x09C863B0, 17)
    list13 = decode_u32_list(data, mapping, 0x09C863F4, 13)
    expected17 = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 14, 14, 15)
    expected13 = (1, 2, 4, 5, 7, 9, 3, 6, 8, 10, 11, 12, 13)
    if list17 != expected17 or list13 != expected13:
        raise AppImageError("INFO menu record lists mismatch")

    filter_calls = [
        {
            "list_address": "0x09c863f4",
            "record_count": 13,
            "filter_load": verify_pc_long_load(
                data,
                mapping,
                0x08EE45C4,
                1,
                0x08EE4654,
                INFO_FILTER,
                "13-record INFO filter",
            ),
            "list_load": verify_pc_long_load(
                data,
                mapping,
                0x08EE45C6,
                4,
                0x08EE4658,
                0x09C863F4,
                "13-record INFO list",
            ),
        },
        {
            "list_address": "0x09c863b0",
            "record_count": 17,
            "filter_load": verify_pc_long_load(
                data,
                mapping,
                0x08EE45FA,
                1,
                0x08EE4654,
                INFO_FILTER,
                "17-record INFO filter",
            ),
            "list_load": verify_pc_long_load(
                data,
                mapping,
                0x08EE45FC,
                4,
                0x08EE466C,
                0x09C863B0,
                "17-record INFO list",
            ),
        },
    ]
    expect_u16(data, mapping, 0x08EE45C8, 0x410B, "13-record filter call")
    expect_u16(data, mapping, 0x08EE45CA, 0xE60D, "13-record count")
    expect_u16(data, mapping, 0x08EE45FE, 0x410B, "17-record filter call")
    expect_u16(data, mapping, 0x08EE4600, 0xE611, "17-record count")

    predicate = verify_pc_long_load(
        data,
        mapping,
        0x08EE4950,
        1,
        0x08EE4BE4,
        GTR_NON_HEV_PREDICATE,
        "INFO kind-7 GT predicate",
    )
    expect_u16(data, mapping, 0x08EE494A, 0x8807, "INFO list kind-7 comparison")
    expect_jsr(data, mapping, 0x08EE4952, 1, "INFO kind-7 predicate call")

    kind_table = decode_signed_word_jump_table(
        data,
        mapping,
        0x08EE3E3C,
        15,
        0x08EE3E3C,
    )
    expected_targets = (
        0x08EE3E5A,
        0x08EE3E60,
        0x08EE3E78,
        0x08EE3E7E,
        0x08EE3E84,
        0x08EE3E92,
        0x08EE3E98,
        0x08EE3E9E,
        0x08EE3EAA,
        0x08EE3F24,
        0x08EE3F2A,
        0x08EE3F3E,
        0x08EE3EA4,
        0x08EE3F4E,
        0x08EE3EB0,
    )
    actual_targets = tuple(int(record["target"], 16) for record in kind_table)
    if actual_targets != expected_targets:
        raise AppImageError("INFO kind dispatch table mismatch")
    kind7_load = verify_pc_long_load(
        data,
        mapping,
        0x08EE3E98,
        2,
        0x08EE3F8C,
        INFO_KIND7_SHEET_GLOBAL,
        "INFO kind-7 sheet global",
    )
    open_load = verify_pc_long_load(
        data,
        mapping,
        0x08EE3F30,
        1,
        0x08EE3F84,
        RESOURCE_OPEN,
        "INFO sheet open function",
    )
    kind7_id = expect_u32(
        data,
        mapping,
        INFO_KIND7_SHEET_GLOBAL,
        INFO_KIND7_RESOURCE_ID,
        "INFO kind-7 sheet resource ID",
    )

    eco_menu = verify_resource(
        data,
        mapping,
        ResourceSpec(
            "NAVI_ID_MENU_ECOSCORE_INFO_FULL",
            0x099C53D8,
            0x099D528C,
            0x01901053,
        ),
    )
    eco_tail = [
        verify_resource(data, mapping, spec) for spec in NAVI_ECO_TAIL_RESOURCES
    ]
    unnamed_tail = []
    for index, global_address in enumerate(range(0x099D5B44, 0x099D5B60, 4), 557):
        expected_id = 0x01A011CE + (index - 557)
        actual_id = expect_u32(
            data,
            mapping,
            global_address,
            expected_id,
            f"unnamed navigation sheet index {index}",
        )
        unnamed_tail.append(
            {
                "catalog_index": index,
                "global_address": hex32(global_address),
                "resource_id": hex32(actual_id),
            }
        )

    expected_callbacks = (
        (0x099D5B58, 0x00000001, 0x0928ED74),
        (0x099D5B58, 0x00000004, 0x0928ED74),
        (0x099D5B58, 0x00010000, 0x0928EE78),
        (0x099D5B58, 0x00000008, 0x0928ED74),
        (0x099D528C, 0x00000004, 0x0928EFD0),
        (0x099D528C, 0x00000008, 0x0928EFD0),
        (0x099D528C, 0x00000080, 0x0928F078),
        (0x00000000, 0x00000000, 0x00000000),
    )
    callbacks = decode_callback_records(data, mapping, 0x09F44FE0, 8)
    if callbacks != expected_callbacks:
        raise AppImageError("INFO kind-7 callback table mismatch")
    callback_report = [
        {
            "address": hex32(0x09F44FE0 + index * 12),
            "object_global": hex32(record[0]),
            "event": hex32(record[1]),
            "handler": hex32(record[2]),
        }
        for index, record in enumerate(callbacks)
    ]

    menu_action = {
        "handler": "0x0928f078",
        "action_0x64_sheet": verify_pc_long_load(
            data,
            mapping,
            0x0928F096,
            2,
            0x0928F0E4,
            0x099D5B50,
            "EcoScore menu action 0x64 sheet",
        ),
        "resource_open": verify_pc_long_load(
            data,
            mapping,
            0x0928F09C,
            1,
            0x0928F0EC,
            RESOURCE_OPEN,
            "EcoScore menu action resource open",
        ),
    }
    markers = [
        expect_c_string(
            data,
            mapping,
            0x09C86B90,
            "/SI/08/X2J9/SOFT/APP0044/HMI/NAVI/INFO/SRC/mnu_navi_info_menu_callback.c",
            "INFO menu source path",
        ),
        expect_c_string(data, mapping, 0x093A6BB8, "EMS_mgr", "EMS task name"),
        expect_c_string(
            data,
            mapping,
            0x09F44660,
            "[EMS]  EcoScorePresentData : %3d \n",
            "EMS EcoScore diagnostic",
        ),
        expect_c_string(
            data,
            mapping,
            0x09F44974,
            "[EMS]  EcoScore : %3d \n",
            "EMS score diagnostic",
        ),
    ]

    return {
        "filter_entry": hex32(INFO_FILTER),
        "filter_calls": filter_calls,
        "record_lists": {
            "17_records": list(list17),
            "13_records": list(list13),
        },
        "kind7_filter": {
            "record_kind": 7,
            "predicate": predicate,
            "required_predicate_result": True,
        },
        "kind_dispatch": {
            "entry": hex32(INFO_KIND_DISPATCHER),
            "jump_table": kind_table,
            "kind7_case": "0x08ee3e98",
            "sheet_global_load": kind7_load,
            "resource_open": open_load,
        },
        "kind7_sheet": {
            "catalog_index": 562,
            "global_address": hex32(INFO_KIND7_SHEET_GLOBAL),
            "resource_id": hex32(kind7_id),
        },
        "eco_score_menu": eco_menu,
        "named_navigation_tail": eco_tail,
        "unnamed_navigation_tail": unnamed_tail,
        "callbacks": callback_report,
        "menu_action": menu_action,
        "markers": markers,
        "main_mfd_sheet_global": hex32(MFD_SHEET_GLOBAL),
        "is_main_mfd_sheet": INFO_KIND7_SHEET_GLOBAL == MFD_SHEET_GLOBAL,
        "conclusion": (
            "The GT-gated INFO record kind 7 opens hidden navigation sheet "
            "0x01a011d3. Its callback table is paired with the explicitly named "
            "NAVI_ID_MENU_ECOSCORE_INFO_FULL resource and handlers in the EMS "
            "code range. It is an EMS/EcoScore navigation path, not the main MFD sheet."
        ),
    }


def analyze_mfd_entry(
    path: Path,
    record: dict[str, Any],
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> dict[str, Any]:
    data, actual_sha256 = verify_input(path, record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
        },
        "verified_regions": [verify_region(data, mapping, spec) for spec in REGIONS],
        "console_function_event": verify_console_route(data, mapping),
        "main_dispatcher": verify_main_dispatcher(data, mapping),
        "internal_hmi_function_event": verify_hmi_function_route(data, mapping),
        "gt_flag_consumers": verify_gt_consumers(data, mapping),
        "info_kind7": verify_info_kind7(data, mapping),
        "findings": [
            (
                "The compiled console candidate mfd 2 0 logs hard-button ID "
                "0x105c and constructs a kind-1 message for the main UI dispatcher."
            ),
            (
                "Kind-1 event 0x105c enters a selector that first attempts an "
                "unresolved navigation override and otherwise resolves module "
                "0x35 with MFD_ID_SHEET_MULTI_METER."
            ),
            (
                "The four direct consumers of the stored non-HEV GT predicate "
                "select navigation text-input and route-selection variants; "
                "they are not the main MFD entry path."
            ),
            (
                "The GT-gated INFO kind-7 record is paired with EcoScore/EMS "
                "resources and callbacks, not MFD_ID_SHEET_MULTI_METER."
            ),
            (
                "Internal HMI action 9 logs the same 0x105c hard-button ID and "
                "sends a kind-5 notification that does not enter the kind-1 selector."
            ),
        ],
        "engineering_consequences": {
            "software_entry_candidate": "mfd 2 0",
            "required_startup_context": (
                "The separately verified VehicleType 0x5245 startup gates must "
                "create and initialize the MFD tasks before this UI path can be "
                "expected to resolve the MFD sheet."
            ),
            "runtime_validation_scope": (
                "The 0x105c route concerns entry into an already initialized MFD. "
                "It only needs runtime tracing if the confirmed VehicleType 0x5245 "
                "availability procedure succeeds but the MFD sheet does not open."
            ),
            "physical_control_status": (
                "The compiled internal action number is known, but no physical "
                "button identity is assigned by this evidence."
            ),
        },
        "interpretation_limits": [
            "This report proves static relationships only for the exact APP.BIN hash.",
            (
                "MFD_ID_SHEET_MULTI_METER is passed to a resolver with module "
                "0x35. A visible screen transition still requires runtime observation."
            ),
            (
                "The navigation override query and predicate are unresolved and "
                "may divert event 0x105c before the main MFD fallback."
            ),
            (
                "The INFO kind-7 EMS/EcoScore identity is established by resource "
                "and callback convergence; its final visible page remains unobserved."
            ),
            (
                "No console command was executed, no CAN frame was read or sent, "
                "and no configuration, firmware, storage, or hardware was changed."
            ),
        ],
    }

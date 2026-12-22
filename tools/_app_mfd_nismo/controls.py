"""Special-function entry, resource bindings, state accessors, and toggle verification."""

from __future__ import annotations

from typing import Any

from tools._app_mfd_nismo.primitives import (
    address_offset,
    expect_c_string,
    expect_u16,
    expect_u32,
    relative_byte_targets,
    verify_callback_table,
    verify_pc_long_load,
    verify_pc_word_load,
    verify_reference_scan,
    verify_resource_globals,
)
from tools._app_mfd_nismo.specs import (
    EXPECTED_PC_LOADS,
    LAPLOG_CALLBACKS,
    LAPLOG_GETTER_ADDRESS,
    LAPLOG_SETTER_ADDRESS,
    LAPLOG_SWITCH_ADDRESS,
    NISMO_CALLBACKS,
    NISMO_FLAG_ADDRESS,
    NISMO_GETTER_ADDRESS,
    NISMO_RUNTIME_CALLBACKS,
    NISMO_SETTER_ADDRESS,
    NISMO_SHEET_GLOBAL,
    NISMO_SHEET_HANDLER_ADDRESS,
    NISMO_SHEET_HANDLER_SLOT,
    NISMO_SHEET_IDENTIFIER_ADDRESS,
    SAVE_REQUEST_ADDRESS,
    PcLoadSpec,
)
from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    sh_conditional_branch_target,
)


def verify_special_function_path(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    help_string = expect_c_string(
        data,
        mapping,
        0x09EFAD84,
        "          p2 = 6     ( SFUNCTIONNSM )\n",
        "SFUNCTIONNSM debug help",
    )
    scene_error = expect_c_string(
        data,
        mapping,
        0x09EFD6FC,
        " SFUNCTIONNSM is active only Gear Position PAGE\n",
        "SFUNCTIONNSM scene diagnostic",
    )

    expect_u16(data, mapping, 0x091E127C, 0xE106, "p2 dispatch maximum")
    expect_u16(data, mapping, 0x091E127E, 0x3916, "p2 range comparison")
    expect_u16(data, mapping, 0x091E1286, 0x0123, "p2 byte-table branch")
    table = data[
        address_offset(mapping, 0x091E128C, 7) : address_offset(mapping, 0x091E128C, 7)
        + 7
    ]
    expected_table = bytes.fromhex("0a16222e3a4652")
    if table != expected_table:
        raise AppImageError("p2 event dispatch table mismatch")
    targets = relative_byte_targets(0x091E128A, table)
    expected_targets = [
        0x091E1294,
        0x091E12A0,
        0x091E12AC,
        0x091E12B8,
        0x091E12C4,
        0x091E12D0,
        0x091E12DC,
    ]
    if targets != expected_targets:
        raise AppImageError("p2 event dispatch targets mismatch")
    sender = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091E12DC, 1, 0x091E1500, 0x091E0FA8, "SFUNCTIONNSM event sender"),
    )
    event_id = verify_pc_word_load(
        data,
        mapping,
        PcLoadSpec(0x091E12DE, 4, 0x091E1412, 0x1137, "SFUNCTIONNSM event ID"),
    )
    expect_u16(data, mapping, 0x091E12E0, 0x410B, "event sender call")

    scene_getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091E3864, 1, 0x091E38B8, 0x091E66B4, "SFUNCTIONNSM scene getter"),
    )
    expect_u16(data, mapping, 0x091E386A, 0x8808, "gear scene comparison")
    branch_opcode = expect_u16(
        data,
        mapping,
        0x091E386C,
        0x8B0A,
        "gear scene mismatch branch",
    )
    mismatch_target = sh_conditional_branch_target(0x091E386C, branch_opcode)
    if mismatch_target != 0x091E3884:
        raise AppImageError("gear scene mismatch target mismatch")
    sheet_global = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E3874, 1, 0x091E38D0, NISMO_SHEET_GLOBAL, "Nismo sheet resource global"
        ),
    )
    opener = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091E3876, 2, 0x091E38D4, 0x08AAADA0, "Nismo resource opener"),
    )
    diagnostic = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E3886, 4, 0x091E38D8, 0x09EFD6FC, "gear-only diagnostic string"
        ),
    )
    return {
        "debug_help": help_string,
        "candidate_console_command": "mfd 2 6",
        "p1": 2,
        "p2": 6,
        "dispatch_table_address": "0x091e128c",
        "dispatch_targets": [hex32(value) for value in targets],
        "event_sender": sender,
        "event_id": event_id,
        "handler": {
            "scene_getter": scene_getter,
            "required_scene_value": 8,
            "required_scene_name": "Gear Position PAGE",
            "mismatch_target": hex32(mismatch_target),
            "sheet_global": sheet_global,
            "sheet_name": "MFD_ID_SHEET_MFD_NISMO_MODE",
            "resource_opener": opener,
            "diagnostic_load": diagnostic,
            "diagnostic_string": scene_error,
        },
        "interpretation": (
            "The debug command reaches the same internal software event as the "
            "SFUNCTIONNSM control. The handler opens the Nismo control only when "
            "the translated current scene equals 8."
        ),
    }


def verify_nismo_resources(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    identifiers = [
        expect_c_string(
            data,
            mapping,
            0x0998BAE5,
            "MFD_ID_BUTTON_MFD_NISMO_BUTTON_TEXT",
            "Nismo button text identifier",
        ),
        expect_c_string(
            data,
            mapping,
            0x0998F7EA,
            "MFD_ID_BUTTON_MFD_NISMO_BUTTON1",
            "Nismo button identifier",
        ),
        expect_c_string(
            data,
            mapping,
            NISMO_SHEET_IDENTIFIER_ADDRESS,
            "MFD_ID_SHEET_MFD_NISMO_MODE",
            "Nismo sheet identifier",
        ),
    ]
    sheet_handler = expect_u32(
        data,
        mapping,
        NISMO_SHEET_HANDLER_SLOT,
        NISMO_SHEET_HANDLER_ADDRESS,
        "Nismo sheet handler pointer",
    )
    return {
        "identifiers": identifiers,
        "resource_globals": verify_resource_globals(data, mapping),
        "sheet_binding": {
            "identifier_address": hex32(NISMO_SHEET_IDENTIFIER_ADDRESS),
            "handler_pointer_slot": hex32(NISMO_SHEET_HANDLER_SLOT),
            "handler": hex32(sheet_handler),
        },
        "nismo_callbacks": verify_callback_table(
            data,
            mapping,
            0x09F01330,
            NISMO_CALLBACKS,
            "Nismo callback table",
        ),
        "laplog_callbacks": verify_callback_table(
            data,
            mapping,
            0x09F01220,
            LAPLOG_CALLBACKS,
            "LapLog switch callback table",
        ),
        "runtime_object_callbacks": verify_callback_table(
            data,
            mapping,
            0x09EFC824,
            NISMO_RUNTIME_CALLBACKS,
            "Nismo runtime callback table",
        ),
    }


def verify_state_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    reference_scans = {}
    for target, expected in EXPECTED_PC_LOADS.items():
        reference_scans[hex32(target)] = verify_reference_scan(
            data,
            mapping,
            target,
            expected,
            f"reference set for {hex32(target)}",
        )

    initial_nismo = expect_u32(
        data,
        mapping,
        NISMO_FLAG_ADDRESS,
        0,
        "initial Nismo flag",
    )
    initial_laplog = expect_u32(
        data,
        mapping,
        LAPLOG_SWITCH_ADDRESS,
        0,
        "initial LapLog switch",
    )
    return {
        "nismo_mode": {
            "storage_address": hex32(NISMO_FLAG_ADDRESS),
            "initial_value": initial_nismo,
            "getter": hex32(NISMO_GETTER_ADDRESS),
            "setter": hex32(NISMO_SETTER_ADDRESS),
        },
        "laplog_switch": {
            "storage_address": hex32(LAPLOG_SWITCH_ADDRESS),
            "initial_value": initial_laplog,
            "getter": hex32(LAPLOG_GETTER_ADDRESS),
            "setter": hex32(LAPLOG_SETTER_ADDRESS),
        },
        "reference_scans": reference_scans,
        "scan_conclusion": (
            "Within the file-backed code range, all direct accesses to both "
            "state words pass through the four verified accessors."
        ),
    }


def verify_toggle_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    on_string = expect_c_string(
        data,
        mapping,
        0x09F0142C,
        "NISMO[ON]",
        "Nismo ON string",
    )
    off_string = expect_c_string(
        data,
        mapping,
        0x09F01438,
        "NISMO[OFF]",
        "Nismo OFF string",
    )
    answer_error = expect_c_string(
        data,
        mapping,
        0x09F01444,
        "MSG_TYPE_HDLMFD_NISMO_MODE_SAVE_ANS ERROR!! \tCode = %d\n",
        "Nismo save answer diagnostic",
    )
    event = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091EF450, 1, 0x091EF4F0, 0x00800000, "Nismo toggle event"),
    )
    getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091EF472, 1, 0x091EF4FC, NISMO_GETTER_ADDRESS, "Nismo toggle getter"
        ),
    )
    setter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091EF47C, 1, 0x091EF500, NISMO_SETTER_ADDRESS, "Nismo toggle setter"
        ),
    )
    expect_u16(data, mapping, 0x091EF47A, 0x2008, "Nismo old-state test")
    expect_u16(data, mapping, 0x091EF480, 0x0429, "Nismo inverse-state move")
    laplog_clear_first = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091EF488,
            1,
            0x091EF504,
            LAPLOG_SETTER_ADDRESS,
            "LapLog clear after Nismo disable",
        ),
    )
    laplog_clear_second = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091EF4BC,
            1,
            0x091EF504,
            LAPLOG_SETTER_ADDRESS,
            "LapLog clear in Nismo OFF path",
        ),
    )
    save = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091EF4D6, 1, 0x091EF52C, SAVE_REQUEST_ADDRESS, "Nismo state save call"
        ),
    )
    return {
        "event": event,
        "state_getter": getter,
        "state_setter": setter,
        "new_state_expression": "old_state == 0",
        "visible_strings": [on_string, off_string],
        "nismo_off_clears_laplog": {
            "first_clear": laplog_clear_first,
            "off_display_path_clear": laplog_clear_second,
            "written_value": 0,
        },
        "save_call": save,
        "save_answer_diagnostic": answer_error,
    }

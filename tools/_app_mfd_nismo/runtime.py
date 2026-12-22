"""Persistence, LapLog switch, runtime consumer verification, and report assembly."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tools._app_mfd_nismo.controls import (
    verify_nismo_resources,
    verify_special_function_path,
    verify_state_contract,
    verify_toggle_contract,
)
from tools._app_mfd_nismo.primitives import (
    expect_c_string,
    expect_u16,
    verify_pc_long_load,
    verify_pc_word_load,
    verify_region,
)
from tools._app_mfd_nismo.specs import (
    FOOTER_MENU_BUTTON_GLOBAL,
    LAPLOG_GETTER_ADDRESS,
    LAPLOG_SETTER_ADDRESS,
    MULTI_METER_SHEET_GLOBAL,
    NISMO_GETTER_ADDRESS,
    NISMO_SETTER_ADDRESS,
    REGIONS,
    RESTORE_STATE_ADDRESS,
    SAVE_REQUEST_ADDRESS,
    SCHEMA_VERSION,
    STATE_READY_FLAG_ADDRESS,
    PcLoadSpec,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AddressMap,
    hex32,
    read_u32,
    verify_input,
)
from tools.app_mfd_laplog import verify_property_copy_contract

if TYPE_CHECKING:
    from pathlib import Path


def verify_persistence(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    ready_load = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E6FDE, 1, 0x091E7028, STATE_READY_FLAG_ADDRESS, "Nismo save-ready flag"
        ),
    )
    nismo_getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E6FEA, 1, 0x091E702C, NISMO_GETTER_ADDRESS, "Nismo save getter"
        ),
    )
    buffer_load = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091E6FF0, 9, 0x091E7030, 0x0C829FD0, "Nismo save buffer"),
    )
    laplog_getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E6FF6, 1, 0x091E7034, LAPLOG_GETTER_ADDRESS, "LapLog save getter"
        ),
    )
    sender = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091E700A, 1, 0x091E7038, 0x091E84D4, "Nismo save message sender"),
    )
    request_id = verify_pc_word_load(
        data,
        mapping,
        PcLoadSpec(0x091E700C, 4, 0x091E7024, 0x119E, "Nismo save message ID"),
    )
    expect_u16(data, mapping, 0x091E7000, 0xE17C, "save payload length")

    restore_buffer = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091E7048, 10, 0x091E70C8, 0x0C829FD4, "Nismo restore buffer"),
    )
    restore_nismo = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E7096, 1, 0x091E70DC, NISMO_SETTER_ADDRESS, "Nismo restore setter"
        ),
    )
    restore_laplog = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E70A2, 1, 0x091E70E0, LAPLOG_SETTER_ADDRESS, "LapLog restore setter"
        ),
    )
    restore_ready = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E70B2,
            2,
            0x091E70E4,
            STATE_READY_FLAG_ADDRESS,
            "Nismo restore-ready flag",
        ),
    )
    return {
        "save": {
            "ready_flag": ready_load,
            "required_ready_value": 1,
            "nismo_getter": nismo_getter,
            "laplog_getter": laplog_getter,
            "buffer": buffer_load,
            "payload_fields": [
                {
                    "name": "nismo_mode",
                    "buffer_offset": "0x74",
                    "address": "0x0c82a044",
                },
                {
                    "name": "laplog_switch",
                    "buffer_offset": "0x78",
                    "address": "0x0c82a048",
                },
            ],
            "payload_length_bytes": 0x7C,
            "request_id": request_id,
            "sender": sender,
        },
        "restore": {
            "entry": hex32(RESTORE_STATE_ADDRESS),
            "buffer": restore_buffer,
            "nismo_setter": restore_nismo,
            "laplog_setter": restore_laplog,
            "invalid_nismo_value_forces_laplog_zero": True,
            "ready_flag": restore_ready,
            "ready_value_written": 1,
        },
    }


def verify_laplog_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    answer_error = expect_c_string(
        data,
        mapping,
        0x09F012F8,
        "MSG_TYPE_HDLMFD_LapLogSw_SAVE_ANS ERROR!! \tCode = %d\n",
        "LapLog switch save answer diagnostic",
    )
    status_getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091EF180, 1, 0x091EF1F4, LAPLOG_GETTER_ADDRESS, "LapLog UI status getter"
        ),
    )
    toggle_getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091EF230, 1, 0x091EF280, LAPLOG_GETTER_ADDRESS, "LapLog toggle getter"
        ),
    )
    toggle_setter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091EF23A, 1, 0x091EF284, LAPLOG_SETTER_ADDRESS, "LapLog toggle setter"
        ),
    )
    save = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091EF262, 1, 0x091EF290, SAVE_REQUEST_ADDRESS, "LapLog switch save call"
        ),
    )
    state_buffer = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091E532E, 8, 0x091E5384, 0x0C8227A0, "LapLog HMI state buffer"),
    )
    hmi_getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E5334, 1, 0x091E53A8, LAPLOG_GETTER_ADDRESS, "LapLog HMI state getter"
        ),
    )
    message_getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E6AF4,
            1,
            0x091E6C64,
            LAPLOG_GETTER_ADDRESS,
            "LapLog message decision getter",
        ),
    )
    message_id = verify_pc_word_load(
        data,
        mapping,
        PcLoadSpec(0x091E6B10, 4, 0x091E6C2A, 0x1195, "LapLog-dependent message ID"),
    )
    return {
        "identity_evidence": answer_error,
        "ui": {
            "status_getter": status_getter,
            "toggle_getter": toggle_getter,
            "toggle_setter": toggle_setter,
            "new_state_expression": "old_state == 0",
            "save_call": save,
        },
        "runtime_consumers": [
            {
                "context": "MFD HMI state assembly",
                "buffer": state_buffer,
                "getter": hmi_getter,
                "stored_buffer_offset": "0x7c",
                "stored_address": "0x0c82281c",
            },
            {
                "context": "outbound MFD message decision",
                "getter": message_getter,
                "message_id": message_id,
                "observed_condition": (
                    "laplog_switch == 1 and the reviewed secondary status word "
                    "equals 0 sets LAP_START data[1] to 1"
                ),
            },
        ],
        "operational_contract": (
            "Message 0x1195 is LAP_START. data[1] equals 1 requests the optional "
            "detailed LapLog initializer; ordinary lap timing is initialized "
            "independently. The full dispatch and file contract is verified by "
            "app_mfd_laplog.py."
        ),
    }


def verify_runtime_effect(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E22F8, 1, 0x091E237C, NISMO_GETTER_ADDRESS, "Nismo runtime getter"
        ),
    )
    current_object = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E2306,
            1,
            0x091E2384,
            0x08AAAA2C,
            "Nismo runtime current-object getter",
        ),
    )
    sheet_global = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E2304,
            8,
            0x091E2380,
            MULTI_METER_SHEET_GLOBAL,
            "Nismo runtime Multi Meter sheet global",
        ),
    )
    scene_getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091E2314, 1, 0x091E2388, 0x091E66B4, "Nismo runtime scene getter"),
    )
    expect_u16(data, mapping, 0x091E231A, 0x880A, "Nismo scene 10 comparison")
    secondary_getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E2326,
            1,
            0x091E2390,
            0x091E8228,
            "Nismo runtime secondary-state getter",
        ),
    )
    expect_u16(
        data,
        mapping,
        0x091E232C,
        0x880A,
        "Nismo secondary state 10 comparison",
    )
    first_update = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E2320, 1, 0x091E238C, 0x08A993AC, "Nismo runtime first UI update"
        ),
    )
    second_update = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E2332, 1, 0x091E2394, 0x08A9D01C, "Nismo runtime second UI update"
        ),
    )
    return {
        "callback_entry": "0x091e22c4",
        "registered_object_global": hex32(FOOTER_MENU_BUTTON_GLOBAL),
        "registered_object_name": "MFD_ID_BUTTON_FOOTER_MENU_BTN",
        "registered_object_resource_id": "0x0170271e",
        "handled_events": ["0x00000004", "0x00000400", "0x00008000"],
        "event_4_conditions": {
            "nismo_getter": getter,
            "required_nismo_value": 1,
            "current_object_getter": current_object,
            "required_object_global": sheet_global,
            "required_object_name": "MFD_ID_SHEET_MULTI_METER",
            "scene_getter": scene_getter,
            "required_scene_value": 10,
            "scene_name": "Time Logger",
            "scene_name_evidence": "high-confidence inference",
            "secondary_state_getter": secondary_getter,
            "reviewed_secondary_value": 10,
        },
        "ui_updates": [
            {"operation": "Activity setter", "load": first_update},
            {"operation": "AutoSleepMode setter", "load": second_update},
        ],
        "exhaustive_getter_consumers": [
            "0x091e22f8 runtime object handler",
            "0x091e6fea save request",
            "0x091ef3a6 Nismo text render",
            "0x091ef472 Nismo toggle handler",
        ],
        "conclusion": (
            "The only Nismo getter consumer outside rendering, toggling, and "
            "persistence enables the footer-menu button when translated scene "
            "10 is active and changes its AutoSleepMode according to the "
            "secondary scene state. Scene 10 is inferred to be Time Logger."
        ),
    }


def analyze_mfd_nismo(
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
        "special_function_path": verify_special_function_path(data, mapping),
        "resources": verify_nismo_resources(data, mapping),
        "state": verify_state_contract(data, mapping),
        "toggle": verify_toggle_contract(data, mapping),
        "persistence": verify_persistence(data, mapping),
        "laplog_switch": verify_laplog_contract(data, mapping),
        "ui_property_contract": verify_property_copy_contract(data, mapping),
        "runtime_effect": verify_runtime_effect(data, mapping),
        "findings": [
            (
                "The exact APP.BIN contains a bound Nismo sheet, button, text "
                "resource, callback table, and save-answer handler."
            ),
            (
                "The mfd p1=2, p2=6 debug path emits software event 0x1137; "
                "the receiver opens the Nismo control only on translated scene "
                "8, identified by its own diagnostic as the Gear Position page."
            ),
            (
                "Nismo mode and LapLogSw are separate zero-initialized state "
                "words saved together by message 0x119e. Disabling Nismo mode "
                "forces LapLogSw to zero."
            ),
            (
                "The only main Nismo-state consumer outside UI and persistence "
                "enables MFD_ID_BUTTON_FOOTER_MENU_BTN on translated scene 10, "
                "inferred to be Time Logger, and adjusts its AutoSleepMode."
            ),
            (
                "The LapLogSw state controls the detailed-log bit in LAP_START "
                "message 0x1195. Ordinary lap timing remains independent."
            ),
        ],
        "engineering_consequences": {
            "control_entry": (
                "After the MFD task is running and the Gear Position page is "
                "active, the compiled special-function path can open the Nismo "
                "control. mfd 2 6 is a static command candidate, not a validated "
                "hardware procedure."
            ),
            "confirmed_scope": (
                "The current evidence confirms a persistent mode, a dependent "
                "LapLog switch, and a Time Logger footer-menu control for "
                "detailed logging. It does not confirm new gauge scales, "
                "additional CAN inputs, or a different CAN subscription set."
            ),
            "next_trace": (
                "Exercise both LAP_START data[1] values, readiness-mask "
                "boundaries, media errors, and every detailed-log row type in "
                "a software harness before hardware use."
            ),
        },
        "interpretation_limits": [
            "This report proves static relationships for one exact APP.BIN hash.",
            (
                "Resource identifiers and callback reachability do not prove that "
                "the controls are visible in every vehicle configuration."
            ),
            (
                "Scene values 8 and 10 are translated runtime values. Only scene "
                "8 is directly named by a compiled diagnostic; scene 10 is "
                "identified as Time Logger by converging static evidence."
            ),
            (
                "No console command was executed, no CAN frame was read or sent, "
                "and no firmware, configuration, storage, or hardware was changed."
            ),
        ],
    }

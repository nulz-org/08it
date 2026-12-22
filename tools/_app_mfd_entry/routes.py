"""Console event, navigation override, main UI dispatcher, and HMI action-9 routes."""

from __future__ import annotations

from typing import Any

from tools._app_mfd_entry.primitives import (
    decode_signed_word_jump_table,
    decode_unsigned_byte_jump_table,
    expect_jsr,
    verify_bra,
)
from tools._app_mfd_entry.specs import (
    CONSOLE_EVENT_HELPER,
    CONSOLE_EVENTS,
    FUNCTION_EVENT,
    MAIN_MFD_SELECTOR,
    MAIN_UI_DISPATCHER,
    MFD_MODULE_ID,
    MFD_SHEET_GLOBAL,
    MFD_SHEET_RESOLVER,
    MFD_SHEET_RESOURCE_ID,
)
from tools.app_image import AddressMap, AppImageError, hex32
from tools.app_mfd_activation import (
    expect_c_string,
    expect_u16,
    expect_u32,
    verify_pc_long_load,
    verify_pc_word_load,
)


def verify_console_route(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    help_strings = [
        expect_c_string(
            data,
            mapping,
            0x09EFAC18,
            "Multi Function Display debug help!\n",
            "MFD console help title",
        ),
        expect_c_string(
            data,
            mapping,
            0x09EFAC88,
            " p1= 2  : send SW Event( prm2 )\n",
            "MFD software-event help",
        ),
        expect_c_string(
            data,
            mapping,
            0x09EFACAC,
            "          p2 = 0     ( FUNCTION )\n",
            "MFD FUNCTION help",
        ),
    ]

    jump_table = decode_unsigned_byte_jump_table(
        data,
        mapping,
        0x091E128C,
        len(CONSOLE_EVENTS),
        0x091E128A,
    )
    expected_targets = tuple(spec.case_address for spec in CONSOLE_EVENTS)
    actual_targets = tuple(int(record["target"], 16) for record in jump_table)
    if actual_targets != expected_targets:
        raise AppImageError("MFD console software-event jump table mismatch")

    events = []
    for spec in CONSOLE_EVENTS:
        helper = verify_pc_long_load(
            data,
            mapping,
            spec.case_address,
            1,
            0x091E1500,
            CONSOLE_EVENT_HELPER,
            f"mfd p2={spec.parameter} event helper",
        )
        event = verify_pc_word_load(
            data,
            mapping,
            spec.event_load_address,
            4,
            spec.event_literal_address,
            spec.event,
            f"mfd p2={spec.parameter} software event",
        )
        call = expect_jsr(
            data,
            mapping,
            spec.case_address + 4,
            1,
            f"mfd p2={spec.parameter} helper call",
        )
        events.append(
            {
                "parameter": spec.parameter,
                "name": spec.name,
                "event": f"0x{spec.event:04x}",
                "case_address": hex32(spec.case_address),
                "helper": helper,
                "event_load": event,
                "call": call,
            }
        )

    helper_loads = {
        "zero_fill": verify_pc_long_load(
            data,
            mapping,
            0x091E0FB6,
            1,
            0x091E0FFC,
            0x09357CE0,
            "console event message zero-fill",
        ),
        "hard_event_trace_function": verify_pc_long_load(
            data,
            mapping,
            0x091E0FC8,
            1,
            0x091E1000,
            0x0820AC14,
            "console HARD event trace function",
        ),
        "hard_event_trace_format_pointer": verify_pc_long_load(
            data,
            mapping,
            0x091E0FCA,
            4,
            0x091E1004,
            0x09EFABEC,
            "console HARD event trace format pointer",
        ),
        "sequence_provider": verify_pc_long_load(
            data,
            mapping,
            0x091E0FD0,
            1,
            0x091E1008,
            0x09370340,
            "console message sequence provider",
        ),
        "kind1_sender": verify_pc_long_load(
            data,
            mapping,
            0x091E0FDC,
            1,
            0x091E100C,
            0x08AEB9F8,
            "console kind-1 sender",
        ),
        "kind2_sender": verify_pc_long_load(
            data,
            mapping,
            0x091E0FE4,
            1,
            0x091E1010,
            0x08AEB8D4,
            "console kind-2 sender",
        ),
    }
    for address, opcode, description in (
        (0x091E0FBE, 0xE902, "message source value 2"),
        (0x091E0FC0, 0x1E91, "message source field +0x04"),
        (0x091E0FC2, 0xE100, "message zero value"),
        (0x091E0FC4, 0x1E12, "message field +0x08"),
        (0x091E0FC6, 0x1E83, "message event field +0x0c"),
        (0x091E0FD6, 0x1E06, "message sequence field +0x18"),
        (0x091E0FD8, 0xE101, "message kind 1 value"),
        (0x091E0FDA, 0x2E12, "message kind field +0x00"),
        (0x091E0FE2, 0x2E92, "message kind 2 field +0x00"),
        (0x091E0FEA, 0xE564, "kind-2 delay value 100"),
    ):
        expect_u16(data, mapping, address, opcode, description)

    function_record = events[0]
    trace_format = expect_c_string(
        data,
        mapping,
        0x09EFABEC,
        "[HARD] PostEvent HARD (hardbtnid = 0x%x)\n",
        "console HARD event trace format",
    )
    return {
        "command_candidate": "mfd 2 0",
        "help_strings": help_strings,
        "event_jump_table": jump_table,
        "events": events,
        "message_helper": {
            "entry": hex32(CONSOLE_EVENT_HELPER),
            "loads": helper_loads,
            "hard_event_trace_format": trace_format,
            "message_size_bytes": 44,
            "kind1_layout": {
                "+0x00_kind": 1,
                "+0x04_source": 2,
                "+0x08_value": 0,
                "+0x0c_event": "helper argument",
                "+0x18_sequence": "value returned by 0x09370340",
            },
            "followup_kind": 2,
            "followup_delay": 100,
        },
        "function_event": function_record,
        "conclusion": (
            "The compiled mfd p1=2, p2=0 branch names the operation FUNCTION, "
            "logs hard-button ID 0x105c, and passes that ID to a helper that "
            "constructs the kind-1 message shape consumed by the main UI dispatcher."
        ),
        "safety_boundary": "The command is reported as a static candidate and was not executed.",
    }


def verify_navigation_override(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    isa_name = expect_c_string(
        data,
        mapping,
        0x099D232F,
        "NAVI_ID_SHEET_ISA_DIRECTION",
        "ISA direction sheet name",
    )
    area_name = expect_c_string(
        data,
        mapping,
        0x099CE813,
        "SMNU_ID_SHEET_AREA_SELECT_LIST",
        "area-select sheet name",
    )
    isa_id = expect_u32(
        data,
        mapping,
        0x099D5AC0,
        0x01A011AD,
        "ISA direction sheet global",
    )
    area_id = expect_u32(
        data,
        mapping,
        0x099D53AC,
        0x01A00FE8,
        "area-select sheet global",
    )
    return {
        "entry": "0x090c740c",
        "state_query": verify_pc_long_load(
            data,
            mapping,
            0x090C7420,
            1,
            0x090C7450,
            0x08D55FE0,
            "navigation override state query",
        ),
        "default_override": {
            "name": isa_name["ascii"],
            "name_address": isa_name["address"],
            "global_address": "0x099d5ac0",
            "resource_id": hex32(isa_id),
            "load": verify_pc_long_load(
                data,
                mapping,
                0x090C742C,
                1,
                0x090C7454,
                0x099D5AC0,
                "ISA direction sheet global load",
            ),
        },
        "alternate_override": {
            "name": area_name["ascii"],
            "name_address": area_name["address"],
            "global_address": "0x099d53ac",
            "resource_id": hex32(area_id),
            "predicate": verify_pc_long_load(
                data,
                mapping,
                0x090C7430,
                1,
                0x090C7458,
                0x08A84B50,
                "area-select override predicate",
            ),
            "load": verify_pc_long_load(
                data,
                mapping,
                0x090C743A,
                1,
                0x090C745C,
                0x099D53AC,
                "area-select sheet global load",
            ),
        },
        "behavior": (
            "The selector returns zero when the state query writes a nonzero "
            "value. Otherwise it selects the ISA direction sheet, or the area-"
            "select sheet when predicate 0x08a84b50 returns 1."
        ),
        "interpretation_limit": (
            "The runtime meanings of the state query and predicate are not "
            "recovered, so their activation conditions remain unresolved."
        ),
    }


def verify_main_dispatcher(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    kind_table = decode_signed_word_jump_table(
        data,
        mapping,
        0x08A8D5E8,
        6,
        0x08A8D5E6,
    )
    expected_kind_targets = (
        0x08A8D5F4,
        0x08A8DD74,
        0x08A8E000,
        0x08A8DD58,
        0x08A8E68E,
        0x08A8E25A,
    )
    actual_kind_targets = tuple(int(record["target"], 16) for record in kind_table)
    if actual_kind_targets != expected_kind_targets:
        raise AppImageError("main UI dispatcher message-kind table mismatch")

    lower_pivot = verify_pc_word_load(
        data,
        mapping,
        0x08A8D5F4,
        1,
        0x08A8D70C,
        0x1059,
        "kind-1 lower event pivot",
    )
    event_pivot = verify_pc_word_load(
        data,
        mapping,
        0x08A8D760,
        1,
        0x08A8D812,
        0x109A,
        "FUNCTION event comparison pivot",
    )
    for address, opcode, description in (
        (0x08A8D76A, 0x71D4, "subtract 0x2c from event pivot"),
        (0x08A8D778, 0x71F0, "subtract 0x10 from event pivot"),
        (0x08A8D782, 0x71FE, "subtract 2 from event pivot"),
        (0x08A8D784, 0x3910, "compare event with derived 0x105c"),
    ):
        expect_u16(data, mapping, address, opcode, description)
    selector_branch = verify_bra(
        data,
        mapping,
        0x08A8D78A,
        MAIN_MFD_SELECTOR,
        "FUNCTION event selector branch",
    )

    mfd_name = expect_c_string(
        data,
        mapping,
        0x09990AFE,
        "MFD_ID_SHEET_MULTI_METER",
        "main MFD sheet name",
    )
    mfd_id = expect_u32(
        data,
        mapping,
        MFD_SHEET_GLOBAL,
        MFD_SHEET_RESOURCE_ID,
        "main MFD sheet global",
    )
    selector = {
        "entry": hex32(MAIN_MFD_SELECTOR),
        "navigation_override_query": verify_pc_long_load(
            data,
            mapping,
            0x08A8DCEC,
            1,
            0x08A8DDA8,
            0x090C740C,
            "navigation override query",
        ),
        "navigation_override_resolver": verify_pc_long_load(
            data,
            mapping,
            0x08A8DCF8,
            1,
            0x08A8DDA4,
            MFD_SHEET_RESOLVER,
            "navigation override sheet resolver",
        ),
        "navigation_override_module": 0x5B,
        "main_sheet_global_load": verify_pc_long_load(
            data,
            mapping,
            0x08A8DD0C,
            1,
            0x08A8DDAC,
            MFD_SHEET_GLOBAL,
            "main MFD sheet global load",
        ),
        "main_sheet": {
            "identifier": mfd_name["ascii"],
            "identifier_address": mfd_name["address"],
            "catalog_index": 0,
            "global_address": hex32(MFD_SHEET_GLOBAL),
            "resource_id": hex32(mfd_id),
        },
        "main_sheet_resolver": verify_pc_long_load(
            data,
            mapping,
            0x08A8DD10,
            1,
            0x08A8DDA4,
            MFD_SHEET_RESOLVER,
            "main MFD sheet resolver",
        ),
        "main_sheet_module": MFD_MODULE_ID,
        "success_followup": verify_pc_long_load(
            data,
            mapping,
            0x08A8DD28,
            1,
            0x08A8DDB0,
            0x08A8BEE4,
            "main MFD selector success followup",
        ),
        "success_followup_argument": 0x12,
    }
    for address, opcode, description in (
        (0x08A8DCFA, 0x410B, "navigation override resolver call"),
        (0x08A8DCFC, 0xE45B, "navigation override module 0x5b"),
        (0x08A8DD0E, 0x6912, "main sheet global dereference"),
        (0x08A8DD12, 0xE435, "main MFD module 0x35"),
        (0x08A8DD14, 0x410B, "main MFD resolver call"),
        (0x08A8DD16, 0x6593, "main MFD resource argument"),
        (0x08A8DD18, 0x8801, "main MFD resolver success comparison"),
        (0x08A8DD2A, 0x410B, "main MFD success followup call"),
        (0x08A8DD2C, 0xE412, "main MFD success followup argument"),
    ):
        expect_u16(data, mapping, address, opcode, description)

    return {
        "entry": hex32(MAIN_UI_DISPATCHER),
        "message_layout": {
            "+0x00_kind": "loaded into r13",
            "+0x08_value": "loaded into r12",
            "+0x0c_event": "loaded into r9",
        },
        "kind_jump_table": kind_table,
        "kind1_target": hex32(expected_kind_targets[0]),
        "function_event_path": {
            "event": f"0x{FUNCTION_EVENT:04x}",
            "lower_pivot": lower_pivot,
            "comparison_pivot": event_pivot,
            "derived_comparison": "0x109a - 0x2c - 0x10 - 2 = 0x105c",
            "selector_branch": selector_branch,
        },
        "selector": selector,
        "navigation_override": verify_navigation_override(data, mapping),
        "conclusion": (
            "A kind-1 message carrying event 0x105c enters the main MFD selector. "
            "The selector first attempts an unresolved navigation override. If "
            "that path is absent or rejected, it resolves module 0x35 with "
            "MFD_ID_SHEET_MULTI_METER."
        ),
    }


def verify_hmi_function_route(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    action_table = decode_unsigned_byte_jump_table(
        data,
        mapping,
        0x091EC430,
        9,
        0x091EC430,
    )
    expected_targets = (
        0x091EC43A,
        0x091EC45C,
        0x091EC472,
        0x091EC496,
        0x091EC50E,
        0x091EC50E,
        0x091EC50E,
        0x091EC50E,
        0x091EC4EA,
    )
    actual_targets = tuple(int(record["target"], 16) for record in action_table)
    if actual_targets != expected_targets:
        raise AppImageError("HMI action jump table mismatch")

    lifecycle_event = verify_pc_long_load(
        data,
        mapping,
        0x091EC400,
        1,
        0x091EC524,
        0x00800000,
        "HMI action lifecycle event",
    )
    action_decoder = verify_pc_long_load(
        data,
        mapping,
        0x091EC414,
        1,
        0x091EC52C,
        0x08AD3860,
        "HMI action decoder",
    )
    event_load = verify_pc_word_load(
        data,
        mapping,
        0x091EC4FE,
        5,
        0x091EC51E,
        FUNCTION_EVENT,
        "HMI action 9 FUNCTION event",
    )
    event_trace_function = verify_pc_long_load(
        data,
        mapping,
        0x091EC500,
        1,
        0x091EC584,
        0x0820AC14,
        "HMI action 9 HARD event trace function",
    )
    event_trace_format_pointer = verify_pc_long_load(
        data,
        mapping,
        0x091EC502,
        4,
        0x091EC588,
        0x09EFEFAC,
        "HMI action 9 HARD event trace format pointer",
    )
    event_trace_format = expect_c_string(
        data,
        mapping,
        0x09EFEFAC,
        "[HARD] PostEvent aLONGTOUCH (hardbtnid = 0x%x)\n",
        "HMI action 9 HARD event trace format",
    )
    notification_sender = verify_pc_long_load(
        data,
        mapping,
        0x091EC508,
        1,
        0x091EC58C,
        0x08AEB9F8,
        "HMI action 9 notification sender",
    )
    for address, opcode, description in (
        (0x091EC4F2, 0xE102, "HMI message source value 2"),
        (0x091EC4F4, 0x1E11, "HMI message source field +0x04"),
        (0x091EC4F6, 0xE100, "HMI message zero value"),
        (0x091EC4F8, 0x1E12, "HMI message field +0x08"),
        (0x091EC4FA, 0xE105, "HMI notification kind 5"),
        (0x091EC4FC, 0x2E12, "HMI message kind field +0x00"),
        (0x091EC506, 0x1E53, "HMI message event field +0x0c"),
    ):
        expect_u16(data, mapping, address, opcode, description)

    kind5_low = verify_pc_word_load(
        data,
        mapping,
        0x08A8E68E,
        1,
        0x08A8E6A8,
        0x1005,
        "kind-5 event-table lower bound",
    )
    kind5_max = verify_pc_word_load(
        data,
        mapping,
        0x08A8E690,
        2,
        0x08A8E6AA,
        0x0113,
        "kind-5 event-table maximum index",
    )
    kind5_table = decode_signed_word_jump_table(
        data,
        mapping,
        0x08A8E6FC,
        0x114,
        0x08A8E6A6,
    )
    function_index = FUNCTION_EVENT - 0x1005
    function_target = kind5_table[function_index]
    if int(function_target["target"], 16) != 0x08A8EA60:
        raise AppImageError("kind-5 FUNCTION event target mismatch")

    return {
        "entry": "0x091ec3dc",
        "lifecycle_event": lifecycle_event,
        "action_decoder": action_decoder,
        "action_jump_table": action_table,
        "function_action": 9,
        "function_case": {
            "address": "0x091ec4ea",
            "event_load": event_load,
            "hard_event_trace_function": event_trace_function,
            "hard_event_trace_format_pointer": event_trace_format_pointer,
            "hard_event_trace_format": event_trace_format,
            "notification_sender": notification_sender,
            "notification_layout": {
                "+0x00_kind": 5,
                "+0x04_source": 2,
                "+0x08_value": 0,
                "+0x0c_event": "0x105c",
            },
        },
        "kind5_dispatch": {
            "lower_bound": kind5_low,
            "maximum_index": kind5_max,
            "function_event_index": function_index,
            "function_event_entry": function_target,
            "function_event_target_role": "common terminal path",
        },
        "conclusion": (
            "Internal HMI action 9 logs aLONGTOUCH hard-button ID 0x105c and "
            "sends a kind-5 notification. That notification maps to the "
            "dispatcher's common terminal path, not to the kind-1 main MFD selector."
        ),
        "interpretation_limit": (
            "The physical control that produces action 9 remains unidentified. "
            "Address 0x09efefac is a diagnostic format string, not an event object."
        ),
    }

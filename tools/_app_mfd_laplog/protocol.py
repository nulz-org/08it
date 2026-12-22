"""Message dispatch, sender ABI, HMI protocol, and LAP_START handler verification."""

from __future__ import annotations

from typing import Any

from tools._app_mfd_laplog.primitives import (
    decode_dispatch_table,
    expect_c_string,
    expect_u16,
    verify_pc_long_load,
    verify_pc_word_load,
)
from tools._app_mfd_laplog.specs import (
    CURRENT_STATUS_ENCODER_ADDRESS,
    HDLMFD_DISPATCH_TABLE_ADDRESS,
    HMI_STATUS_REDUCER_ADDRESS,
    LAP_START_HANDLER_ADDRESS,
    LAPLOG_INITIALIZER_ADDRESS,
    LAPLOG_SWITCH_GETTER_ADDRESS,
    MESSAGE_SENDER_ADDRESS,
    MESSAGES,
    PcLoadSpec,
)
from tools.app_image import AddressMap, AppImageError, hex32


def verify_message_dispatch(
    data: bytes,
    mapping: AddressMap,
) -> list[dict[str, Any]]:
    actual = decode_dispatch_table(
        data,
        mapping,
        HDLMFD_DISPATCH_TABLE_ADDRESS,
        len(MESSAGES),
    )
    expected = [(spec.request_id, spec.handler) for spec in MESSAGES]
    if actual != expected:
        raise AppImageError(
            "lap and travel HDLMFD dispatch table does not match the expected set"
        )
    records = []
    for index, spec in enumerate(MESSAGES):
        diagnostic = expect_c_string(
            data,
            mapping,
            spec.diagnostic_address,
            spec.diagnostic,
            f"{spec.name} answer diagnostic",
        )
        records.append(
            {
                "request_id": f"0x{spec.request_id:04x}",
                "name": spec.name,
                "dispatch_record_address": hex32(
                    HDLMFD_DISPATCH_TABLE_ADDRESS + index * 8
                ),
                "handler": hex32(spec.handler),
                "answer_code": hex32(spec.answer_code),
                "answer_diagnostic": diagnostic,
            }
        )
    return records


def verify_sender_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    expected_opcodes = {
        0x091E84E8: 0x6843,
        0x091E84EA: 0x6953,
        0x091E84EC: 0x6A63,
        0x091E84EE: 0x6B73,
        0x091E84F8: 0x688D,
        0x091E84FA: 0x699D,
        0x091E8504: 0x61E3,
        0x091E8506: 0x7108,
        0x091E8508: 0x2181,
        0x091E850A: 0x7102,
        0x091E850C: 0x2191,
        0x091E850E: 0x1EA3,
        0x091E8510: 0x1EB4,
        0x091E8512: 0x1EC5,
        0x091E8514: 0x1ED6,
        0x091E8516: 0xE048,
        0x091E8518: 0x02EE,
        0x091E851A: 0x1E27,
    }
    for address, opcode in expected_opcodes.items():
        expect_u16(data, mapping, address, opcode, "message sender opcode")
    queue = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091E851C, 1, 0x091E8544, 0x0CBFED44, "HMI to HDLMFD queue global"),
    )
    send = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091E851E, 2, 0x091E8548, 0x08209D74, "HMI to HDLMFD queue sender"),
    )
    return {
        "entry": hex32(MESSAGE_SENDER_ADDRESS),
        "size_bytes": 32,
        "fields": [
            {"offset": "0x08", "width": 2, "source": "r4", "name": "request_id"},
            {"offset": "0x0a", "width": 2, "source": "r5", "name": "operation"},
            {"offset": "0x0c", "width": 4, "source": "r6", "name": "data[0]"},
            {"offset": "0x10", "width": 4, "source": "r7", "name": "data[1]"},
            {
                "offset": "0x14",
                "width": 4,
                "source": "stack argument 0",
                "name": "data[2]",
            },
            {
                "offset": "0x18",
                "width": 4,
                "source": "stack argument 1",
                "name": "data[3]",
            },
            {
                "offset": "0x1c",
                "width": 4,
                "source": "stack argument 2",
                "name": "data[4]",
            },
        ],
        "queue": queue,
        "send_function": send,
    }


def verify_hmi_protocol(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    message_loads = (
        ("LAP_STOP", 0x091E69B8, 0x091E6A3E, 0x1197),
        ("TRAVEL_STOP", 0x091E6A10, 0x091E6A42, 0x119A),
        ("LAP_START enabled", 0x091E6B10, 0x091E6C2A, 0x1195),
        ("LAP_START normal", 0x091E6B26, 0x091E6C2A, 0x1195),
        ("TRAVEL_START", 0x091E6B66, 0x091E6C2C, 0x1198),
        ("LAP_MARK", 0x091E6BD0, 0x091E6C2E, 0x1196),
        ("TRAVEL_MARK", 0x091E6C02, 0x091E6C30, 0x1199),
    )
    loads = [
        {
            "context": context,
            "load": verify_pc_word_load(
                data,
                mapping,
                PcLoadSpec(instruction, 4, literal, value, f"{context} request ID"),
            ),
        }
        for context, instruction, literal, value in message_loads
    ]

    expect_u16(data, mapping, 0x091E6AB8, 0x880A, "lap scene comparison")
    expect_u16(data, mapping, 0x091E6B3C, 0x880B, "travel scene comparison")
    expect_u16(data, mapping, 0x091E6BA6, 0x880A, "lap mark state comparison")
    expect_u16(data, mapping, 0x091E6BEA, 0x880B, "travel mark state comparison")

    laplog_getter = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E6AF4,
            1,
            0x091E6C64,
            LAPLOG_SWITCH_GETTER_ADDRESS,
            "LAP_START LapLogSw getter",
        ),
    )
    status_base = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E6AFE, 1, 0x091E6C68, 0x0C8227E0, "LAP_START status structure base"
        ),
    )
    expect_u16(
        data,
        mapping,
        0x091E6B00,
        0x511E,
        "LAP_START status load at base plus 0x38",
    )
    expect_u16(data, mapping, 0x091E6B12, 0x6503, "LAP_START operation value")
    expect_u16(data, mapping, 0x091E6B14, 0x66C3, "LAP_START data[0]")
    expect_u16(data, mapping, 0x091E6B18, 0x6703, "enabled LAP_START data[1]")
    expect_u16(data, mapping, 0x091E6B28, 0xE501, "normal LAP_START operation")
    expect_u16(data, mapping, 0x091E6B2A, 0x66C3, "normal LAP_START data[0]")
    expect_u16(data, mapping, 0x091E6B2C, 0xE700, "normal LAP_START data[1]")

    status_reducer = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x091E5328,
            1,
            0x091E53A4,
            HMI_STATUS_REDUCER_ADDRESS,
            "HMI lap-start status reducer",
        ),
    )
    state_base = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x091E532E, 8, 0x091E5384, 0x0C8227A0, "HMI state base"),
    )
    return {
        "request_loads": loads,
        "scene_values": {
            "10": {
                "direct_behavior": "emits LAP_START, LAP_MARK, and LAP_STOP requests",
                "page_name": "Time Logger",
                "page_name_evidence": "high-confidence inference",
            },
            "11": {
                "direct_behavior": "emits TRAVEL_START, TRAVEL_MARK, and TRAVEL_STOP requests",
                "page_name": "Drivers Notes",
                "page_name_evidence": "direct compiled diagnostic",
            },
        },
        "lap_start": {
            "operation": 1,
            "data_0": "32-bit event value loaded from the HMI event at offset 0x18",
            "data_1": {
                "value_when_enabled": 1,
                "condition": "LapLogSw equals 1 and the reduced HMI status equals 0",
                "value_otherwise": 0,
            },
            "data_2_to_4": [0, 0, 0],
            "laplog_getter": laplog_getter,
            "status_structure_base": status_base,
            "status_field_address": "0x0c822818",
        },
        "state_assembly": {
            "status_reducer": status_reducer,
            "state_base": state_base,
            "status_offset": "0x78",
            "laplog_switch_offset": "0x7c",
        },
        "interpretation_limit": (
            "The scene-10 name follows from its complete LAP request set, the "
            "adjacent directly named Drivers Notes scene, and compiled Time "
            "Logger strings. No single recovered symbol directly binds the "
            "numeric scene value 10 to that display name."
        ),
    }


def verify_lap_start_handler(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    status_encoder = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x092126A2,
            1,
            0x092127B4,
            CURRENT_STATUS_ENCODER_ADDRESS,
            "LAP_START current-status encoder",
        ),
    )
    standard_start = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x09212726, 1, 0x092127D0, 0x09210474, "ordinary lap-start initializer"
        ),
    )
    laplog_state = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x0921272C, 10, 0x092127D4, 0x0C9E63E8, "detailed LapLog state"),
    )
    detail_initializer = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x0921275A,
            1,
            0x092127DC,
            LAPLOG_INITIALIZER_ADDRESS,
            "detailed LapLog initializer",
        ),
    )
    expect_u16(data, mapping, 0x0921274C, 0x912C, "LapLog readiness mask load")
    readiness_mask = expect_u16(
        data,
        mapping,
        0x092127A8,
        0x05F0,
        "LapLog readiness mask literal",
    )
    expect_u16(data, mapping, 0x0921274E, 0x2218, "LapLog readiness mask test")
    expect_u16(data, mapping, 0x09212752, 0x58B4, "LAP_START data[1] load")
    expect_u16(data, mapping, 0x09212756, 0x8801, "LAP_START data[1] comparison")
    expect_u16(data, mapping, 0x09212764, 0x2A81, "LapLog active-state write")

    buffer_base = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x092107A0, 4, 0x092107F4, 0x0EC46DC0, "detailed LapLog buffer"),
    )
    buffer_size = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x0921079C, 5, 0x092107EC, 0x00021778, "detailed LapLog buffer size"
        ),
    )
    request_id = verify_pc_word_load(
        data,
        mapping,
        PcLoadSpec(
            0x092107A8, 4, 0x092107EA, 0x1195, "detailed LapLog initializer request ID"
        ),
    )
    file_setup = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(0x092107AE, 1, 0x092107FC, 0x09211344, "detailed LapLog file setup"),
    )
    record_setup = verify_pc_long_load(
        data,
        mapping,
        PcLoadSpec(
            0x092107B4, 1, 0x09210800, 0x09210F58, "detailed LapLog record setup"
        ),
    )
    return {
        "entry": hex32(LAP_START_HANDLER_ADDRESS),
        "status_encoder": status_encoder,
        "ordinary_lap_timer": {
            "initializer": standard_start,
            "runs_before_detailed_log_decision": True,
        },
        "detailed_log_gate": {
            "message_field": "data[1] at message offset 0x10",
            "required_value": 1,
            "current_status_mask": f"0x{readiness_mask:04x}",
            "required_mask_result": 0,
            "state": laplog_state,
            "state_value_written": 1,
            "initializer": detail_initializer,
        },
        "detailed_initializer": {
            "entry": hex32(LAPLOG_INITIALIZER_ADDRESS),
            "buffer": buffer_base,
            "buffer_size": buffer_size,
            "request_id": request_id,
            "file_setup": file_setup,
            "record_setup": record_setup,
        },
        "conclusion": (
            "LAP_START always initializes ordinary lap timing after its status "
            "checks. data[1] equals 1 requests the additional detailed LapLog "
            "path, which is accepted only when status mask 0x05f0 is clear."
        ),
    }

"""Activation gate, console write path, and top-level activation analyzer."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tools._app_mfd_activation.primitives import (
    address_offset,
    code_record,
    expect_bytes,
    expect_c_string,
    expect_u16,
    expect_u32,
    low_order_write_bytes,
    scan_pc_word_loads,
    signed_u16,
    verify_mfd_task,
    verify_pc_long_load,
    verify_pc_word_load,
)
from tools._app_mfd_activation.specs import (
    CONFIG_HANDLER_PREFIX,
    CONFIG_WRITE_CASE_PREFIX,
    CONFIG_WRITE_DEFAULT_CODE,
    EMS_ROOT_INIT_GATE_CODE,
    EMS_TASK_GATE_CODE,
    EMS_TASK_SPEC,
    GATE_AND_MFD_TASK_CODE,
    MFD_ROOT_INIT_GATE_CODE,
    MFD_TASK_SPECS,
    SCHEMA_VERSION,
    SECONDARY_ENTRY_ADDRESS,
    VEHICLE_TYPE_VALUE,
)
from tools._app_mfd_activation.startup import (
    verify_secondary_configuration_reads,
    verify_startup_chain,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AddressMap,
    AppImageError,
    hex32,
    read_u16,
    read_u32,
    sh_conditional_branch_target,
    verify_input,
)

if TYPE_CHECKING:
    from pathlib import Path


def verify_activation_gate(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    mfd_task_code = expect_bytes(
        data,
        mapping,
        0x08212AF6,
        GATE_AND_MFD_TASK_CODE,
        "vehicle-type MFD gate and task creation code",
    )
    constant_load = verify_pc_word_load(
        data,
        mapping,
        0x08212AF6,
        1,
        0x08212C26,
        VEHICLE_TYPE_VALUE,
        "MFD vehicle-type gate",
    )
    expect_u16(data, mapping, 0x08212AF8, 0x60E2, "MFD vehicle-type load")
    expect_u16(data, mapping, 0x08212AFA, 0x3010, "MFD vehicle-type comparison")
    branch_opcode = expect_u16(
        data,
        mapping,
        0x08212AFC,
        0x8B25,
        "MFD non-match branch",
    )
    non_match_target = sh_conditional_branch_target(0x08212AFC, branch_opcode)
    if non_match_target != 0x08212B4A:
        raise AppImageError("MFD non-match branch target mismatch")

    task_creator = expect_u32(
        data,
        mapping,
        0x08212C4C,
        0x082099DC,
        "MFD task creator pointer",
    )
    expect_u32(
        data,
        mapping,
        0x08209AC4,
        0x0936DBC0,
        "underlying task creation target",
    )
    expect_u32(
        data,
        mapping,
        0x08209AC8,
        0x0936A360,
        "message queue creation target",
    )
    task_create_error = expect_u32(
        data,
        mapping,
        0x08209AE0,
        0x093A4078,
        "task creator error string pointer",
    )
    expect_c_string(
        data,
        mapping,
        task_create_error,
        "TaskCreate",
        "task creator error string",
    )

    ems_task_code = expect_bytes(
        data,
        mapping,
        0x08212BAE,
        EMS_TASK_GATE_CODE,
        "GT-R and HEV-type EMS task gate",
    )
    expect_u16(data, mapping, 0x08212BAE, 0x51E2, "EMS HEV-type load")
    expect_u16(data, mapping, 0x08212BB0, 0x2118, "EMS HEV-type zero test")
    ems_task_constant = verify_pc_word_load(
        data,
        mapping,
        0x08212BB4,
        1,
        0x08212C26,
        VEHICLE_TYPE_VALUE,
        "EMS task vehicle-type gate",
    )
    expect_u16(data, mapping, 0x08212BB6, 0x60E2, "EMS vehicle-type load")
    expect_u16(data, mapping, 0x08212BB8, 0x3010, "EMS vehicle-type comparison")
    ems_task_branch_opcode = expect_u16(
        data,
        mapping,
        0x08212BC2,
        0x8D14,
        "EMS task false-condition branch",
    )
    ems_task_skip_target = sh_conditional_branch_target(
        0x08212BC2,
        ems_task_branch_opcode,
    )
    if ems_task_skip_target != 0x08212BEE:
        raise AppImageError("EMS task skip target mismatch")

    mfd_root_init_code = expect_bytes(
        data,
        mapping,
        0x08212F54,
        MFD_ROOT_INIT_GATE_CODE,
        "MFD root-initialization gate",
    )
    mfd_root_constant = verify_pc_word_load(
        data,
        mapping,
        0x08212F54,
        1,
        0x08212FDC,
        VEHICLE_TYPE_VALUE,
        "MFD root-initialization vehicle-type gate",
    )
    mfd_root_branch_opcode = expect_u16(
        data,
        mapping,
        0x08212F5A,
        0x8B05,
        "MFD root-initialization non-match branch",
    )
    mfd_root_skip_target = sh_conditional_branch_target(
        0x08212F5A,
        mfd_root_branch_opcode,
    )
    if mfd_root_skip_target != 0x08212F68:
        raise AppImageError("MFD root-initialization skip target mismatch")
    mfd_root_init = verify_pc_long_load(
        data,
        mapping,
        0x08212F62,
        1,
        0x082130DC,
        0x09200ECC,
        "HDLMFD_RootInit call target",
    )
    mfd_root_error = expect_c_string(
        data,
        mapping,
        expect_u32(
            data,
            mapping,
            0x09200F18,
            0x09F03BE0,
            "HDLMFD_RootInit diagnostic pointer",
        ),
        "[ERR] SYS_Pwr_notifyReq(rc:%d) - HDLMFD_RootInit\n",
        "HDLMFD_RootInit diagnostic",
    )

    ems_root_init_code = expect_bytes(
        data,
        mapping,
        0x08212F74,
        EMS_ROOT_INIT_GATE_CODE,
        "GT-R and HEV-type EMS root-initialization gate",
    )
    expect_u16(data, mapping, 0x08212F74, 0x51E2, "EMS root HEV-type load")
    expect_u16(data, mapping, 0x08212F76, 0x2118, "EMS root HEV-type zero test")
    ems_root_constant = verify_pc_word_load(
        data,
        mapping,
        0x08212F7A,
        1,
        0x08212FDC,
        VEHICLE_TYPE_VALUE,
        "EMS root-initialization vehicle-type gate",
    )
    ems_root_branch_opcode = expect_u16(
        data,
        mapping,
        0x08212F88,
        0x8904,
        "EMS root-initialization false-condition branch",
    )
    ems_root_skip_target = sh_conditional_branch_target(
        0x08212F88,
        ems_root_branch_opcode,
    )
    if ems_root_skip_target != 0x08212F94:
        raise AppImageError("EMS root-initialization skip target mismatch")
    ems_root_init = verify_pc_long_load(
        data,
        mapping,
        0x08212F8E,
        1,
        0x082130E4,
        0x0928953C,
        "EMS_Mgr_initByRoot call target",
    )
    ems_root_diagnostic = expect_c_string(
        data,
        mapping,
        expect_u32(
            data,
            mapping,
            0x09289554,
            0x09F431BC,
            "EMS_Mgr_initByRoot diagnostic pointer",
        ),
        "EMS_Mgr_initByRoot() called\n",
        "EMS_Mgr_initByRoot diagnostic",
    )

    literal_inventory = scan_pc_word_loads(
        data,
        mapping,
        SECONDARY_ENTRY_ADDRESS,
        0x08212FDC,
        VEHICLE_TYPE_VALUE,
    )
    expected_loads = (
        "0x08212af6",
        "0x08212bb4",
        "0x08212f54",
        "0x08212f7a",
    )
    actual_loads = tuple(record["instruction_address"] for record in literal_inventory)
    if actual_loads != expected_loads:
        raise AppImageError("secondary-entry 0x5245 literal-load inventory mismatch")

    return {
        "compared_value": f"0x{VEHICLE_TYPE_VALUE:04x}",
        "vehicle_type_source": "zero-extended root_getVehicleType result stored at r14",
        "direct_startup_literal_inventory": {
            "range_start": hex32(SECONDARY_ENTRY_ADDRESS),
            "range_end_exclusive": "0x08212fdc",
            "count": len(literal_inventory),
            "loads": literal_inventory,
            "scope": (
                "All raw PC-relative 16-bit loads of 0x5245 in the reviewed "
                "secondary-entry range."
            ),
        },
        "task_creator": {
            "address": hex32(task_creator),
            "function": code_record(data, mapping, task_creator, 216),
            "observed_role": "task and message-queue creation wrapper",
            "underlying_task_target": "0x0936dbc0",
            "message_queue_target": "0x0936a360",
        },
        "mfd_task_gate": {
            "code": mfd_task_code,
            "constant_load": constant_load,
            "condition": "VehicleType == 0x5245",
            "non_match_branch_target": hex32(non_match_target),
            "non_match_effect": "skips both MFD task creation calls",
            "match_effect": "executes both MFD task creation calls",
            "tasks": [verify_mfd_task(data, mapping, spec) for spec in MFD_TASK_SPECS],
        },
        "ems_task_gate": {
            "code": ems_task_code,
            "constant_load": ems_task_constant,
            "condition": "HevType == 0 and VehicleType == 0x5245",
            "false_condition_branch_target": hex32(ems_task_skip_target),
            "task": verify_mfd_task(data, mapping, EMS_TASK_SPEC),
            "role_boundary": (
                "The embedded task name is EMS_mgr; its complete subsystem "
                "semantics are not inferred from the name."
            ),
        },
        "root_initialization_gates": [
            {
                "id": "mfd_root_initialization",
                "code": mfd_root_init_code,
                "constant_load": mfd_root_constant,
                "condition": "VehicleType == 0x5245",
                "false_condition_branch_target": hex32(mfd_root_skip_target),
                "call_target": mfd_root_init,
                "target_function": code_record(data, mapping, 0x09200ECC, 64),
                "identified_by": mfd_root_error,
                "embedded_name": "HDLMFD_RootInit",
            },
            {
                "id": "ems_root_initialization",
                "code": ems_root_init_code,
                "constant_load": ems_root_constant,
                "condition": "HevType == 0 and VehicleType == 0x5245",
                "false_condition_branch_target": hex32(ems_root_skip_target),
                "call_target": ems_root_init,
                "target_function": code_record(data, mapping, 0x0928953C, 20),
                "identified_by": ems_root_diagnostic,
                "embedded_name": "EMS_Mgr_initByRoot",
            },
        ],
    }


def verify_console_write_path(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    command_help = expect_c_string(
        data,
        mapping,
        0x096259E0,
        "      ActionCommand        = 'sys 2 9 Table DataId WriteData'\n",
        "normal configuration write help",
    )
    vehicle_type_help = expect_c_string(
        data,
        mapping,
        0x09625B98,
        "       1  = Vehicle type\n",
        "vehicle-type data ID help",
    )

    dispatch_table_load = verify_pc_long_load(
        data,
        mapping,
        0x082C010E,
        1,
        0x082C0164,
        0x096208DC,
        "sys subcommand dispatch table",
    )
    sys_config_record = 0x096208DC + 2 * 8
    expect_u32(
        data,
        mapping,
        sys_config_record,
        0x082C65F8,
        "sys group 2 handler",
    )
    expect_u32(
        data,
        mapping,
        sys_config_record + 4,
        0x0962090C,
        "sys group 2 description",
    )
    sys_description = expect_c_string(
        data,
        mapping,
        0x0962090C,
        "SYS Config table dbg.",
        "sys group 2 description",
    )

    handler_prefix = expect_bytes(
        data,
        mapping,
        0x082C65F8,
        CONFIG_HANDLER_PREFIX,
        "configuration command handler prefix",
    )
    stack_size = expect_u16(
        data,
        mapping,
        0x082C67B6,
        0x07BC,
        "configuration handler stack size",
    )
    argument_stack_offset = expect_u16(
        data,
        mapping,
        0x082C67B8,
        0x07B8,
        "WriteData stack offset",
    )
    expect_bytes(
        data,
        mapping,
        0x082C6EB0,
        CONFIG_WRITE_CASE_PREFIX,
        "configuration write case prefix",
    )

    switch_table_base = 0x082C662C
    case_9_entry_address = switch_table_base + (9 - 1) * 2
    case_9_displacement = read_u16(
        data,
        address_offset(mapping, case_9_entry_address, 2),
    )
    case_9_target = switch_table_base + signed_u16(case_9_displacement)
    if case_9_target != 0x082C6EB0:
        raise AppImageError("configuration command case 9 target mismatch")

    default_code = expect_bytes(
        data,
        mapping,
        0x082C6FF6,
        CONFIG_WRITE_DEFAULT_CODE,
        "normal configuration write path",
    )
    buffer_stack_offset = expect_u16(
        data,
        mapping,
        0x082C7030,
        argument_stack_offset,
        "normal write buffer stack offset",
    )
    metadata_base = expect_u32(
        data,
        mapping,
        0x082C7054,
        0x09624FB0,
        "configuration metadata base",
    )
    write_target = expect_u32(
        data,
        mapping,
        0x082C705C,
        0x082C5754,
        "normal configuration write target",
    )
    vehicle_type_record_address = metadata_base + 1 * 12
    vehicle_type_size = expect_u32(
        data,
        mapping,
        vehicle_type_record_address,
        2,
        "vehicle-type metadata size",
    )
    write_function = code_record(data, mapping, write_target, 168)
    expect_u32(
        data,
        mapping,
        0x082C5814,
        metadata_base,
        "SYS_CNF_write metadata base",
    )

    write_value = VEHICLE_TYPE_VALUE
    write_bytes = low_order_write_bytes(write_value, vehicle_type_size)
    return {
        "command_help": command_help,
        "vehicle_type_help": vehicle_type_help,
        "candidate_command": "sys 2 9 1 1 0x5245",
        "argument_mapping": {
            "sys_group": 2,
            "function": 9,
            "table": 1,
            "data_id": 1,
            "write_data": "0x00005245",
        },
        "sys_dispatch": {
            "table_load": dispatch_table_load,
            "group_2_record_address": hex32(sys_config_record),
            "handler_address": "0x082c65f8",
            "description": sys_description,
        },
        "configuration_handler": {
            "entry_window": handler_prefix,
            "stack_size_bytes": stack_size,
            "write_data_stack_offset": argument_stack_offset,
            "case_9_table_entry_address": hex32(case_9_entry_address),
            "case_9_signed_displacement": signed_u16(case_9_displacement),
            "case_9_target": hex32(case_9_target),
            "normal_write_path": default_code,
            "normal_write_buffer_stack_offset": buffer_stack_offset,
        },
        "write_call": {
            "target_address": hex32(write_target),
            "target_function": write_function,
            "table": 1,
            "data_id": 1,
            "buffer_source": "low bytes of the 32-bit WriteData argument",
            "size_bytes": vehicle_type_size,
            "payload_hex": write_bytes.hex(),
            "payload_numeric_value": f"0x{int.from_bytes(write_bytes, 'little'):04x}",
        },
    }


def analyze_mfd_activation(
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
        "mapping_base_address": hex32(mapping.base_address),
        "startup_chain": verify_startup_chain(data, mapping),
        "secondary_configuration_reads": verify_secondary_configuration_reads(
            data,
            mapping,
        ),
        "mfd_activation_gate": verify_activation_gate(data, mapping),
        "console_write_path": verify_console_write_path(data, mapping),
        "interpretation_limits": [
            "This report proves static control flow for one exact APP.BIN hash.",
            (
                "Static task creation paths do not prove successful runtime "
                "initialization or display output."
            ),
            (
                "The reviewed secondary entry contains four direct 0x5245 "
                "comparisons: MFD task creation, EMS task creation, MFD root "
                "initialization, and EMS root initialization."
            ),
            (
                "The direct startup inventory does not exclude independent "
                "vehicle-type reads or table-driven behavior elsewhere in APP.BIN."
            ),
            (
                "Console availability, persistence, reset behavior, and rollback "
                "remain unverified on hardware."
            ),
            (
                "No firmware image, storage medium, configuration table, or target "
                "hardware was modified."
            ),
        ],
    }

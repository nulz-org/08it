#!/usr/bin/env python3
"""Verify APP.BIN evidence related to the 08IT console and MFD report."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __package__:
    from .app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        pc_relative_long_literal_address,
        pc_relative_word_literal_address,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
else:
    from app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        pc_relative_long_literal_address,
        pc_relative_word_literal_address,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )


SCHEMA_VERSION = 5
ABSENT_ASCII = ("xncnf",)
CALL_TARGET_ARGUMENT_LOCATIONS = (
    "r4",
    "r5",
    "r6",
    "r7",
    "stack+0x00",
    "stack+0x04",
    "stack+0x08",
    "stack+0x0c",
    "stack+0x10",
    "stack+0x14",
)


@dataclass(frozen=True)
class StringSpec:
    identifier: str
    text: str
    expected_offsets: tuple[int, ...]


@dataclass(frozen=True)
class CommandSpec:
    name: str
    name_offset: int
    entry_offset: int
    handler_address: int


@dataclass(frozen=True)
class CommandTableSpec:
    start_offset: int
    command_count: int
    terminator_name: str
    table_sha256: str


@dataclass(frozen=True)
class VehicleLabelTraceSpec:
    comparison_load_offset: int
    equal_branch_offset: int
    equal_target_offset: int
    label_load_offset: int
    value: int
    label: str


@dataclass(frozen=True)
class TokenSpec:
    token: str
    expected_offsets: tuple[int, ...]


@dataclass(frozen=True)
class CodeRegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class LiteralSpec:
    identifier: str
    file_offset: int
    value: int


STRING_SPECS = (
    StringSpec("console_prompt_plain", "xanavi>", (0x01620068,)),
    StringSpec("console_prompt_after_newline", "\nxanavi>", (0x016C87F0,)),
    StringSpec("sys_command_group", "SYS Config table dbg.", (0x0161E90C,)),
    StringSpec("sys_read_help", "  1 = SYS_CNF_read\n", (0x016233B8,)),
    StringSpec("sys_table_read_help", "  2 = SYS_CNF_tblRead\n", (0x01623478,)),
    StringSpec("sys_all_read_help", "  3 = SYS_CNF_allRead\n", (0x01623530,)),
    StringSpec(
        "sys_auto_select_read_help",
        "  4 = SYS_CNF_autoSelRead\n",
        (0x016235D4,),
    ),
    StringSpec(
        "sys_auto_select_table_read_help",
        "  5 = SYS_CNF_autoSelTblRead\n",
        (0x01623690,),
    ),
    StringSpec(
        "sys_auto_select_all_read_help",
        "  6 = SYS_CNF_autoSelAllRead\n",
        (0x0162375C,),
    ),
    StringSpec("sys_write_with_copy_help", "  7 = SYS_CNF_write\n", (0x01623808,)),
    StringSpec("sys_all_write_help", "  8 = SYS_CNF_allWrite\n", (0x0162390C,)),
    StringSpec("sys_normal_write_help", "  9 = SYS_CNF_write\n", (0x016239C8,)),
    StringSpec(
        "factory_configuration_heading",
        "\nFACTORY CONFIGURATION TABLE DATA\n",
        (0x016C67E8,),
    ),
    StringSpec(
        "vehicle_type_format",
        "Vehicle type = 0x%04X (",
        (0x016C6980,),
    ),
    StringSpec("murano_vehicle_label", "P42D,E42D", (0x016C69E4,)),
    StringSpec("d52e_vehicle_label", "D52E", (0x016C6A04,)),
    StringSpec(
        "vehicle_type_reader_error",
        "##### root_getVehicleType SYS_CNF_autoSelRead ReadError #####\n",
        (0x013A4594,),
    ),
    StringSpec("mfd_task_name", "HDLMFD_Task", (0x013A4B74,)),
    StringSpec("mfd_file_name", "HDLMFD_File", (0x013A4B80,)),
    StringSpec(
        "mfd_source_file",
        "/SI/08/X2J9/SOFT/APP0044/HMI/MFD/SRC/mnu_mfd_com.c",
        (0x01EFBBAC,),
    ),
    StringSpec("mfd_multi_meter_sheet", "MFD_ID_SHEET_MULTI_METER", (0x0198EAFE,)),
    StringSpec("mfd_self_check_sheet", "MFD_ID_SHEET_MFD_SELFCHK1", (0x0198EC84,)),
    StringSpec("mfd_nismo_sheet", "MFD_ID_SHEET_MFD_NISMO_MODE", (0x0198ED0C,)),
    StringSpec(
        "usb_debug_marker_name",
        "UsbDebugStart.ivanaX",
        (0x01856A80,),
    ),
    StringSpec(
        "usb_debug_start_banner",
        "***** USB Debug Console START *****\n",
        (0x018566B4,),
    ),
    StringSpec(
        "usb_function_driver_name",
        "Custom Chip USB function driver",
        (0x01F81D8C,),
    ),
    StringSpec("usb_cdc_event_task", "tCdcEvtChk", (0x016C45EC,)),
    StringSpec("usb_cdc_signal_task", "tCdcSigWatch", (0x016C45F8,)),
    StringSpec("usb_tty_path", "/tyCo/usb", (0x016C4608,)),
    StringSpec(
        "usb_console_ready_banner",
        "\n\n###Start USB Debug Console !!###\n",
        (0x016C4614,),
    ),
    StringSpec(
        "usb_reboot_command_help",
        " --- [CMD] usbrb ---\n",
        (0x016C450C,),
    ),
    StringSpec("usb_reboot_map_help", "  0: Reboot(MapRenew)\n", (0x016C4524,)),
    StringSpec(
        "usb_reboot_beatjam_help",
        "  1: Reboot(BeatJam)\n",
        (0x016C453C,),
    ),
    StringSpec(
        "usb_debug_command_help",
        "  2: Start of USB Debug\n",
        (0x016C4554,),
    ),
    StringSpec(
        "call_result_format",
        "\nvalue = %d, = 0x%x\n",
        (0x0161F3E0,),
    ),
    StringSpec(
        "fcopy_boot_stub_message",
        "no support.[for boot]\n",
        (0x01627DE8,),
    ),
    StringSpec("memory_write_input_format", "%x%1s", (0x013A32F0,)),
    StringSpec(
        "memory_write_byte_prompt",
        "%08x:  %02x-",
        (0x013A32C0, 0x01F5BB6C),
    ),
    StringSpec(
        "memory_write_halfword_prompt",
        "%08x:  %04x-",
        (0x013A32D0, 0x01F5BB7C),
    ),
    StringSpec(
        "memory_write_word_prompt",
        "%08x:  %08x-",
        (0x013A32E0, 0x01F5BBB0),
    ),
    StringSpec(
        "memory_display_row_prefix",
        "%08x:  ",
        (0x013A32FC, 0x01F5BBC0),
    ),
    StringSpec(
        "memory_display_row_transition",
        "  *%16s*\n%08x:  ",
        (0x013A3310, 0x01F5BBD4),
    ),
    StringSpec(
        "memory_display_row_suffix",
        "  *%16s*\n",
        (0x013A333C, 0x01F5BC0C),
    ),
)

MFD_METRIC_SPECS = (
    TokenSpec("HMI_MFD_ID_INVISIBLE", (0x01EF9C2D,)),
    TokenSpec("HMI_MFD_ID_NONE", (0x01EF9C69,)),
    TokenSpec("HMI_MFD_ID_EG_COOLANT_TEMP", (0x01EF94D4, 0x01EF9CA5)),
    TokenSpec("HMI_MFD_ID_EG_OIL_TEMP", (0x01EF950C, 0x01EF9CE1)),
    TokenSpec("HMI_MFD_ID_EG_OIL_PRESSURE", (0x01EF9544, 0x01EF9D1D)),
    TokenSpec("HMI_MFD_ID_TM_OIL_PRESSURE", (0x01EF957C, 0x01EF9D59)),
    TokenSpec("HMI_MFD_ID_TM_OIL_TEMP", (0x01EF95B4, 0x01EF9D95)),
    TokenSpec("HMI_MFD_ID_BOOST_PRESSURE", (0x01EF95EC, 0x01EF9DD1)),
    TokenSpec("HMI_MFD_ID_VEHICLE_SPEED", (0x01EF9624, 0x01EF9E0D)),
    TokenSpec("HMI_MFD_ID_AP_OSF_GAUGE", (0x01EF965C, 0x01EF9E49)),
    TokenSpec(
        "HMI_MFD_ID_TORQUE_DISTRIBUTION_RATIO",
        (0x01EF9694, 0x01EF9E85),
    ),
    TokenSpec("HMI_MFD_ID_FUEL_REMAINDER", (0x01EF96CC, 0x01EF9F39)),
    TokenSpec("HMI_MFD_ID_FUEL_DISTANCE_TO_EMPTY", (0x01EF9704,)),
    TokenSpec("HMI_MFD_ID_FUEL_CONSUMPTION", (0x01EF973C, 0x01EF9F75)),
    TokenSpec("HMI_MFD_ID_FUEL_EFFICIENCY", (0x01EF9774, 0x01EF9FB1)),
    TokenSpec(
        "HMI_MFD_ID_VEHICLE_GRAVITY_ABSOLUTE",
        (0x01EF97AC, 0x01EF9EC1),
    ),
    TokenSpec(
        "HMI_MFD_ID_VEHICLE_GRAVITY_ACCEL",
        (0x01EF97E4, 0x01EF9EFD),
    ),
    TokenSpec("HMI_MFD_ID_VEHICLE_GRAVITY_BRAKE", (0x01EF981C,)),
    TokenSpec("HMI_MFD_ID_VEHICLE_GRAVITY_LATERAL", (0x01EF9854,)),
    TokenSpec("HMI_MFD_ID_GEAR_POSITION", (0x01EF988C, 0x01EF9FED)),
    TokenSpec("HMI_MFD_ID_STEERING_ANGLE", (0x01EF98C4, 0x01EFA029)),
    TokenSpec("HMI_MFD_ID_BRAKE_FLUID_PRESSURE", (0x01EF98FC,)),
    TokenSpec("HMI_MFD_ID_SMART_GRAPH", (0x01EF9934,)),
    TokenSpec("HMI_MFD_ID_GPS_CLOCK", (0x01EF996C,)),
    TokenSpec("HMI_MFD_ID_CIRCUIT_MODE", (0x01EFA065,)),
)

MFD_CAN_GETTER_SPECS = (
    TokenSpec("VcanInfoGet_TrqCtrl_RN1", (0x01F0435C, 0x01F04394)),
    TokenSpec("VcanInfoGet_METMSG1", (0x01F04484, 0x01F044B8)),
    TokenSpec("VcanInfoGet_BscInfo1", (0x01F04554, 0x01F04588)),
    TokenSpec("VcanInfoGet_VclDynam02", (0x01F0465C, 0x01F04690)),
    TokenSpec("VcanInfoGet_BscInfo2", (0x01F04784, 0x01F047B8)),
    TokenSpec("VcanInfoGet_ECM_GenStat", (0x01F0485C, 0x01F04894)),
    TokenSpec("VcanInfoGet_ECM_to_ITM", (0x01F049AC, 0x01F049E0)),
    TokenSpec("VcanInfoGet_METER_MFData1", (0x01F04AA4, 0x01F04ADC)),
    TokenSpec("VcanInfoGet_LWSOUT", (0x01F04C34, 0x01F04C64)),
    TokenSpec(
        "VcanInfoGet_CLST_MFFastData1",
        (0x01F04D80, 0x01F04DBC),
    ),
    TokenSpec("VcanInfoGet_Brake_GenData", (0x01F04F44, 0x01F04F7C)),
    TokenSpec("VcanInfoGet_CLST_GenStat", (0x01F05044, 0x01F0507C)),
)
MFD_CAN_CONTEXT_SUFFIXES = (
    " ERROR[HDLMFD_VCANINFO_ELSE]",
    " ERROR[HDLMFD_VCANINFO_LOSS]",
)

COMMAND_SPECS = (
    CommandSpec("sys", 0x01F4E960, 0x01F4E248, 0x082C0100),
    CommandSpec("usbrb", 0x01F4E8A4, 0x01F4E350, 0x084EF8C0),
    CommandSpec("xrcnf", 0x01F4E768, 0x01F4E500, 0x084F7EA8),
    CommandSpec("mfd", 0x01F4E6E8, 0x01F4E580, 0x091E1028),
    CommandSpec("mgrvcan", 0x01F4E694, 0x01F4E5E0, 0x0831FC18),
    CommandSpec("candiag", 0x01F4E69C, 0x01F4E5D8, 0x08326410),
    CommandSpec("mgrcan", 0x01F4E6A4, 0x01F4E5D0, 0x08B3EF14),
)

COMMAND_TABLE_SPEC = CommandTableSpec(
    start_offset=0x01F4DE48,
    command_count=254,
    terminator_name="btm",
    table_sha256="d9ecc788014256e1adb45ff53babd7c66586282b768e93c9b4c0a69a4816fb30",
)

CONSOLE_COMMAND_CODE_REGIONS = (
    CodeRegionSpec(
        "numeric_argument_parser",
        0x082C1D68,
        258,
        "1fd8f177e792ee42200e6e64bf30094585a8161e890417b2ca2e31d5d4d76877",
    ),
    CodeRegionSpec(
        "command_lookup",
        0x082C1E7C,
        134,
        "8afc5b2e5b08bbc6a9090e27b6cdc62f7e5054dca6248447ed8ec25bc3c5cc13",
    ),
    CodeRegionSpec(
        "twelve_argument_dispatch",
        0x082C1F14,
        62,
        "a922bc74d4669e847e7b712c1b503925050b41098b4a150d7a5f537cbf350f20",
    ),
    CodeRegionSpec(
        "command_line_parser",
        0x082C1F52,
        346,
        "8a5b5d819caeb97d5261dd5605c6d3872844dab2d6fdc3b933471c6f5421327d",
    ),
    CodeRegionSpec(
        "interactive_console_loop",
        0x082C2100,
        200,
        "4dd3cee9a2a13b4ee01019f2900ebc5104bfc445c451972e018d7e930a8380b5",
    ),
    CodeRegionSpec(
        "arbitrary_call_handler",
        0x082BFDE8,
        76,
        "1b3b0680df6fbe70a41fec984ecfbf4187aabd5aeb2ee14767f62a6af8303858",
    ),
    CodeRegionSpec(
        "interactive_memory_write_handler",
        0x0820C5CC,
        346,
        "fab2797d4a9a2bc86cfc2aa648ee68878ba7edc536a71628d2d9d33f9a9b06d8",
    ),
    CodeRegionSpec(
        "memory_display_handler",
        0x0820C75C,
        470,
        "c6140894d1bd9a0f22a6b3a5266fd9c412b0843a2109a11637cb46ebae13c585",
    ),
    CodeRegionSpec(
        "fcopy_boot_stub",
        0x082D492C,
        24,
        "2b8d739a6bd6da722604a013a666d859f7b59e1e566a3809b306ade6b828130d",
    ),
)

USB_CONSOLE_CODE_REGIONS = (
    CodeRegionSpec(
        "usb_function_driver_init",
        0x084ECE70,
        350,
        "2d61f98006fa33307b8b06235630acb7355623bf1b014c0d626f96d4553fceab",
    ),
    CodeRegionSpec(
        "usb_debug_start",
        0x084EF81C,
        124,
        "f6e585b5e30931f747245febc8fd98a33067ea9953dd9978bba682e9e9f142c9",
    ),
    CodeRegionSpec(
        "usbrb_handler",
        0x084EF8C0,
        174,
        "1519aa64a43ffac938707403583471ecfb03447b1306f7b90d34154f79f65bc6",
    ),
    CodeRegionSpec(
        "cdc_signal_watch",
        0x084F04F4,
        114,
        "1c994e2e144f5b4b896408d0c623fd0716e18ab3e009e7d6eb3f8d33c1144459",
    ),
    CodeRegionSpec(
        "cdc_event_check",
        0x084F0584,
        172,
        "3273e51aac0a2983dd57b72a01b134c820c5d02974cd21c3af20d1b1e8e8292a",
    ),
    CodeRegionSpec(
        "cdc_task_start",
        0x084F065C,
        164,
        "cda28bba38e4872dc30b302c1d11213b5ed527435b8144b15fe2fa906d852409",
    ),
    CodeRegionSpec(
        "console_descriptor_redirect",
        0x084F0778,
        168,
        "965cffc4a2cd481a4f0ab0b03819d397fc5cc8c1cd4644f78707f9bfd3d98469",
    ),
    CodeRegionSpec(
        "usb_tty_attach",
        0x084F0864,
        152,
        "9d090f7e9fa87d054bcb798b4da4432ad9af9ca070512cd8e44137386ea2e75d",
    ),
    CodeRegionSpec(
        "system_reboot_adapter",
        0x082CAEB0,
        56,
        "c1c642a1be0e267e0976c2a30711882b4093011d575fec9a4dab8994e7cef5bc",
    ),
    CodeRegionSpec(
        "global_standard_descriptor_setter",
        0x093400A0,
        24,
        "b50a3973259436e260e6587c70d47918954dd7e0c2960a3a6ddd800974801b76",
    ),
    CodeRegionSpec(
        "usb_manager_insert_handler",
        0x089D9920,
        360,
        "fe944bb1d5f35b6554bb1f1354a5a91d1141ad84ba92a92d6f1a7e55214d4309",
    ),
    CodeRegionSpec(
        "console_mode_shift_handler",
        0x0914D390,
        404,
        "b51fdee9f68ff1394bac7a338c19c6d7dc3ed68a3ab1db792c9e61998e9a4434",
    ),
)

USB_CONSOLE_LITERALS = (
    LiteralSpec("debug_state", 0x004ED898, 0x09F83E40),
    LiteralSpec("usb_function_driver_init", 0x004ED8A4, 0x084ECE70),
    LiteralSpec("cdc_task_start", 0x004ED8B0, 0x084F065C),
    LiteralSpec("cdc_event_task_entry", 0x004EE714, 0x084F0584),
    LiteralSpec("cdc_event_task_name", 0x004EE71C, 0x096C65EC),
    LiteralSpec("cdc_signal_task_entry", 0x004EE724, 0x084F04F4),
    LiteralSpec("cdc_signal_task_name", 0x004EE728, 0x096C65F8),
    LiteralSpec("usb_tty_attach", 0x004EE730, 0x084F0864),
    LiteralSpec("usb_tty_path", 0x004EE908, 0x096C6608),
    LiteralSpec("tty_driver_install", 0x004EE90C, 0x09349700),
    LiteralSpec("file_open", 0x004EE910, 0x0933F560),
    LiteralSpec("console_ready_banner", 0x004EE924, 0x096C6614),
    LiteralSpec("console_descriptor_redirect", 0x004EE92C, 0x084F0778),
    LiteralSpec("global_standard_descriptor_setter", 0x004EE824, 0x093400A0),
    LiteralSpec("log_descriptor_setter", 0x004EE830, 0x09341360),
    LiteralSpec("usbrb_restart_adapter", 0x004ED978, 0x082CAEB0),
    LiteralSpec("usbrb_debug_start", 0x004ED988, 0x084EF81C),
    LiteralSpec("system_reboot_request", 0x002C8EEC, 0x082BE0E4),
    LiteralSpec("marker_probe", 0x009D7A98, 0x089DA0A8),
    LiteralSpec("marker_debug_start", 0x009D7AA0, 0x084EF81C),
    LiteralSpec("marker_semaphore_create", 0x009D7AA4, 0x082097D8),
    LiteralSpec("marker_semaphore_wait", 0x009D7AA8, 0x082098B8),
    LiteralSpec("console_mode_debug_start", 0x0114B564, 0x084EF81C),
)

USB_DEBUG_STATE_ADDRESS = 0x09F83E40
USB_DEBUG_STATE_POINTER_OFFSETS = (0x004ED898,)
USB_CDC_TERMINATION_LITERAL_OFFSETS = (0x004EE566, 0x004EE630)
USB_CDC_TERMINATION_EVENT = 0x00FF

VEHICLE_4244_TRACE = VehicleLabelTraceSpec(
    comparison_load_offset=0x004F646E,
    equal_branch_offset=0x004F6476,
    equal_target_offset=0x004F662E,
    label_load_offset=0x004F6630,
    value=0x4244,
    label="P42D,E42D",
)


def terminated_ascii_offsets(data: bytes, text: str) -> tuple[int, ...]:
    needle = text.encode("ascii") + b"\x00"
    offsets: list[int] = []
    start = 0
    while True:
        offset = data.find(needle, start)
        if offset < 0:
            break
        if offset == 0 or data[offset - 1] == 0:
            offsets.append(offset)
        start = offset + 1
    return tuple(offsets)


def ascii_token_offsets(data: bytes, token: str) -> tuple[int, ...]:
    needle = token.encode("ascii")
    offsets: list[int] = []
    start = 0
    while True:
        offset = data.find(needle, start)
        if offset < 0:
            break
        offsets.append(offset)
        start = offset + 1
    return tuple(offsets)


def verify_tokens(
    data: bytes,
    mapping: AddressMap,
    specs: tuple[TokenSpec, ...],
) -> list[dict[str, Any]]:
    records = []
    for spec in specs:
        actual_offsets = ascii_token_offsets(data, spec.token)
        if actual_offsets != spec.expected_offsets:
            expected = ", ".join(hex_offset(value) for value in spec.expected_offsets)
            actual = ", ".join(hex_offset(value) for value in actual_offsets)
            raise AppImageError(
                f"unexpected offsets for {spec.token}: expected [{expected}], "
                f"got [{actual}]"
            )
        records.append(
            {
                "token": spec.token,
                "occurrences": [
                    {
                        "file_offset": hex_offset(offset),
                        "address": hex32(
                            mapping.offset_to_address(offset, len(spec.token))
                        ),
                    }
                    for offset in actual_offsets
                ],
            }
        )
    return records


def verify_mfd_can_getters(
    data: bytes,
    mapping: AddressMap,
    specs: tuple[TokenSpec, ...] = MFD_CAN_GETTER_SPECS,
) -> list[dict[str, Any]]:
    records = verify_tokens(data, mapping, specs)
    for spec, record in zip(specs, records):
        if len(spec.expected_offsets) != len(MFD_CAN_CONTEXT_SUFFIXES):
            raise AppImageError(
                f"MFD CAN getter {spec.token} must have ELSE and LOSS contexts"
            )
        contexts = []
        for offset, suffix in zip(spec.expected_offsets, MFD_CAN_CONTEXT_SUFFIXES):
            expected = (spec.token + suffix + "\n").encode("ascii") + b"\x00"
            if data[offset : offset + len(expected)] != expected:
                raise AppImageError(
                    f"MFD CAN getter context mismatch at {hex_offset(offset)}"
                )
            contexts.append(suffix.removeprefix(" ERROR[").removesuffix("]"))
        record["contexts"] = contexts
    return records


def verify_strings(data: bytes, mapping: AddressMap) -> list[dict[str, Any]]:
    records = []
    for spec in STRING_SPECS:
        actual_offsets = terminated_ascii_offsets(data, spec.text)
        if actual_offsets != spec.expected_offsets:
            expected = ", ".join(hex_offset(value) for value in spec.expected_offsets)
            actual = ", ".join(hex_offset(value) for value in actual_offsets)
            raise AppImageError(
                f"unexpected offsets for {spec.identifier}: expected [{expected}], "
                f"got [{actual}]"
            )
        occurrences = [
            {
                "file_offset": hex_offset(offset),
                "address": hex32(mapping.offset_to_address(offset, len(spec.text) + 1)),
            }
            for offset in actual_offsets
        ]
        records.append(
            {
                "id": spec.identifier,
                "ascii": spec.text,
                "nul_terminated": True,
                "occurrences": occurrences,
            }
        )
    return records


def verify_command(
    data: bytes,
    mapping: AddressMap,
    spec: CommandSpec,
) -> dict[str, Any]:
    expected_name = spec.name.encode("ascii") + b"\x00"
    actual_name = data[spec.name_offset : spec.name_offset + len(expected_name)]
    if actual_name != expected_name:
        raise AppImageError(
            f"command name mismatch at {hex_offset(spec.name_offset)}"
        )

    name_address = mapping.offset_to_address(spec.name_offset, len(expected_name))
    entry_name_address = read_u32(data, spec.entry_offset)
    handler_address = read_u32(data, spec.entry_offset + 4)
    if entry_name_address != name_address:
        raise AppImageError(f"command {spec.name!r} registry name pointer mismatch")
    if handler_address != spec.handler_address:
        raise AppImageError(f"command {spec.name!r} registry handler mismatch")

    handler_offset = mapping.address_to_offset(handler_address, 16)
    prefix = data[handler_offset : handler_offset + 16]
    return {
        "name": spec.name,
        "registry_entry_file_offset": hex_offset(spec.entry_offset),
        "name_file_offset": hex_offset(spec.name_offset),
        "name_address": hex32(name_address),
        "handler_address": hex32(handler_address),
        "handler_file_offset": hex_offset(handler_offset),
        "handler_prefix_hex": prefix.hex(),
        "handler_prefix_sha256": hashlib.sha256(prefix).hexdigest(),
    }


def read_nul_ascii(
    data: bytes,
    offset: int,
    *,
    maximum_bytes: int = 64,
) -> str:
    if offset < 0 or offset >= len(data):
        raise AppImageError(f"ASCII offset outside input: {hex_offset(offset)}")
    end = data.find(b"\x00", offset, min(len(data), offset + maximum_bytes + 1))
    if end < 0:
        raise AppImageError(
            f"unterminated ASCII string at {hex_offset(offset)}"
        )
    raw = data[offset:end]
    if not raw:
        raise AppImageError(f"empty ASCII string at {hex_offset(offset)}")
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError as error:
        raise AppImageError(
            f"non-ASCII command name at {hex_offset(offset)}"
        ) from error


def verify_command_table(
    data: bytes,
    mapping: AddressMap,
    spec: CommandTableSpec = COMMAND_TABLE_SPEC,
) -> dict[str, Any]:
    record_size = 8
    record_count = spec.command_count + 1
    table_size = record_count * record_size
    table_end = spec.start_offset + table_size
    if table_end > len(data):
        raise AppImageError("command table extends past input")
    table_sha256 = hashlib.sha256(data[spec.start_offset:table_end]).hexdigest()
    if table_sha256 != spec.table_sha256:
        raise AppImageError(
            "command table SHA-256 mismatch: "
            f"expected {spec.table_sha256}, got {table_sha256}"
        )

    entries: list[dict[str, Any]] = []
    names: set[str] = set()
    for index in range(record_count):
        entry_offset = spec.start_offset + index * record_size
        name_address = read_u32(data, entry_offset)
        handler_address = read_u32(data, entry_offset + 4)
        name_offset = mapping.address_to_offset(name_address, 1)
        name = read_nul_ascii(data, name_offset)
        is_terminator = index == spec.command_count

        if is_terminator:
            if name != spec.terminator_name or handler_address != 0:
                raise AppImageError("command table terminator mismatch")
        else:
            if handler_address == 0:
                raise AppImageError(
                    f"zero handler before command terminator at index {index}"
                )
            if name == spec.terminator_name:
                raise AppImageError(
                    f"early command terminator at index {index}"
                )
            if name in names:
                raise AppImageError(f"duplicate command name: {name}")
            names.add(name)
            handler_offset = mapping.address_to_offset(handler_address, 2)
            entries.append(
                {
                    "index": index,
                    "name": name,
                    "registry_entry_file_offset": hex_offset(entry_offset),
                    "name_address": hex32(name_address),
                    "name_file_offset": hex_offset(name_offset),
                    "handler_address": hex32(handler_address),
                    "handler_file_offset": hex_offset(handler_offset),
                }
            )

    return {
        "start_address": hex32(
            mapping.offset_to_address(spec.start_offset, table_size)
        ),
        "start_file_offset": hex_offset(spec.start_offset),
        "record_size_bytes": record_size,
        "command_count": spec.command_count,
        "terminator": {
            "index": spec.command_count,
            "name": spec.terminator_name,
            "registry_entry_file_offset": hex_offset(
                spec.start_offset + spec.command_count * record_size
            ),
            "handler_address": hex32(0),
        },
        "table_size_bytes_including_terminator": table_size,
        "table_sha256": table_sha256,
        "commands": entries,
    }


def verify_console_command_abi(
    data: bytes,
    mapping: AddressMap,
    command_table: dict[str, Any],
) -> dict[str, Any]:
    commands = {entry["name"]: entry for entry in command_table["commands"]}
    expected_handlers = {
        "m": 0x0820C5CC,
        "d": 0x0820C75C,
        "call": 0x082BFDE8,
        "fcopy": 0x082D492C,
    }
    selected = {}
    for name, expected_handler in expected_handlers.items():
        try:
            entry = commands[name]
        except KeyError as error:
            raise AppImageError(f"missing console command: {name}") from error
        if entry["handler_address"] != hex32(expected_handler):
            raise AppImageError(f"unexpected handler for console command {name}")
        selected[name] = entry

    return {
        "code_regions": verify_code_regions(
            data, mapping, CONSOLE_COMMAND_CODE_REGIONS
        ),
        "selected_registry_entries": selected,
        "line_and_argument_parser": {
            "input_read_limit_bytes": 80,
            "command_name_comparison": "case-sensitive strcmp",
            "maximum_numeric_arguments": 12,
            "missing_numeric_arguments": "zero-filled",
            "separators": ["ASCII whitespace", "comma"],
            "decimal_default": True,
            "hexadecimal_prefix": "0x",
            "signed_input_supported": False,
            "hexadecimal_digits": "0-9, a-f, A-F",
            "dispatch_argument_count": 12,
        },
        "call": {
            "handler_address": hex32(0x082BFDE8),
            "first_argument": "unchecked target function address",
            "target_argument_count": 10,
            "parsed_argument_mapping": {
                "0": "unchecked target function address",
                "1_to_4": "target r4 through r7",
                "5_to_10": "target stack+0x00 through stack+0x14",
                "11": "ignored",
            },
            "target_argument_locations": list(CALL_TARGET_ARGUMENT_LOCATIONS),
            "parser_argument_11_ignored": True,
            "missing_target_arguments": "zero",
            "return_format": "\\nvalue = %d, = 0x%x\\n",
            "post_handler_console_separator": "\\n",
            "following_prompt": "xanavi>",
            "target_address_validation": False,
        },
        "memory_write": {
            "command": "m",
            "handler_address": hex32(0x0820C5CC),
            "command_arguments": ["start address", "access width"],
            "valid_widths_bytes": [1, 2, 4],
            "invalid_nonzero_width_fallback_bytes": 1,
            "zero_arguments_reuse_persistent_state": True,
            "address_alignment": "round down to access width",
            "mode": "interactive sequential memory access",
            "input_format": "%x%1s",
            "prompt_formats": {
                "1": "%08x:  %02x-",
                "2": "%08x:  %04x-",
                "4": "%08x:  %08x-",
            },
            "response_pacing_observation": (
                "The handler prints the current address/value prompt before "
                "each input and advances the address only after a blank or "
                "successfully parsed value."
            ),
            "blank_line": "advance without writing",
            "invalid_line": "leave interactive mode",
            "successful_line": "store one value and advance by width",
            "address_bounds_check": False,
            "cache_synchronization": False,
        },
        "memory_display": {
            "command": "d",
            "handler_address": hex32(0x0820C75C),
            "command_arguments": ["start address", "item count", "access width"],
            "valid_widths_bytes": [1, 2, 4],
            "zero_arguments_reuse_persistent_state": True,
            "address_alignment": "round down to access width",
            "row_width_bytes": 16,
            "row_address_format": "%08x:  ",
            "value_formats": {
                "1": "%02x",
                "2": "%04x",
                "4": "%08x",
            },
            "row_transition_format": "  *%16s*\\n%08x:  ",
            "row_suffix_format": "  *%16s*\\n",
            "address_bounds_check": False,
        },
        "fcopy": {
            "handler_address": hex32(0x082D492C),
            "behavior": "prints no support.[for boot] and returns zero",
            "file_copy_implemented": False,
        },
        "development_implication": {
            "stock_ram_write_primitive": True,
            "stock_ram_readback_primitive": True,
            "stock_arbitrary_call_primitive": True,
            "stock_file_copy_primitive": False,
            "direct_code_upload_requires_explicit_cache_sync": True,
            "hardware_session_verified": False,
            "safety_boundary": (
                "The commands perform unchecked reads, writes, and calls. A host-side "
                "transcript, exact target range, checksum verification, cache "
                "synchronization, and rollback procedure are required before any "
                "hardware experiment."
            ),
        },
    }


def u32_value_offsets(data: bytes, value: int) -> tuple[int, ...]:
    needle = value.to_bytes(4, "little")
    offsets: list[int] = []
    start = 0
    while True:
        offset = data.find(needle, start)
        if offset < 0:
            break
        offsets.append(offset)
        start = offset + 1
    return tuple(offsets)


def verify_code_regions(
    data: bytes,
    mapping: AddressMap,
    specs: tuple[CodeRegionSpec, ...],
) -> list[dict[str, Any]]:
    records = []
    for spec in specs:
        offset = mapping.address_to_offset(spec.address, spec.size_bytes)
        region = data[offset : offset + spec.size_bytes]
        actual_sha256 = hashlib.sha256(region).hexdigest()
        if actual_sha256 != spec.sha256:
            raise AppImageError(
                f"code region {spec.identifier} SHA-256 mismatch: "
                f"expected {spec.sha256}, got {actual_sha256}"
            )
        records.append(
            {
                "id": spec.identifier,
                "address": hex32(spec.address),
                "file_offset": hex_offset(offset),
                "size_bytes": spec.size_bytes,
                "sha256": actual_sha256,
            }
        )
    return records


def verify_literals(
    data: bytes,
    mapping: AddressMap,
    specs: tuple[LiteralSpec, ...],
) -> list[dict[str, Any]]:
    records = []
    for spec in specs:
        actual = read_u32(data, spec.file_offset)
        if actual != spec.value:
            raise AppImageError(
                f"literal {spec.identifier} mismatch at "
                f"{hex_offset(spec.file_offset)}: expected {hex32(spec.value)}, "
                f"got {hex32(actual)}"
            )
        records.append(
            {
                "id": spec.identifier,
                "literal_address": hex32(
                    mapping.offset_to_address(spec.file_offset, 4)
                ),
                "literal_file_offset": hex_offset(spec.file_offset),
                "value": hex32(actual),
            }
        )
    return records


def verify_usb_debug_console(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    state_pointer_offsets = u32_value_offsets(data, USB_DEBUG_STATE_ADDRESS)
    if state_pointer_offsets != USB_DEBUG_STATE_POINTER_OFFSETS:
        expected = ", ".join(
            hex_offset(offset) for offset in USB_DEBUG_STATE_POINTER_OFFSETS
        )
        actual = ", ".join(hex_offset(offset) for offset in state_pointer_offsets)
        raise AppImageError(
            "unexpected direct USB debug state pointer occurrences: "
            f"expected [{expected}], got [{actual}]"
        )

    termination_literals = []
    for offset in USB_CDC_TERMINATION_LITERAL_OFFSETS:
        actual = read_u16(data, offset)
        if actual != USB_CDC_TERMINATION_EVENT:
            raise AppImageError(
                f"USB CDC termination event mismatch at {hex_offset(offset)}"
            )
        termination_literals.append(
            {
                "address": hex32(mapping.offset_to_address(offset, 2)),
                "file_offset": hex_offset(offset),
                "value": f"0x{actual:04x}",
            }
        )

    return {
        "code_regions": verify_code_regions(
            data, mapping, USB_CONSOLE_CODE_REGIONS
        ),
        "verified_literals": verify_literals(data, mapping, USB_CONSOLE_LITERALS),
        "marker_entry": {
            "path": "/x/UsbDebugStart.ivanaX",
            "probe_address": hex32(0x089DA0A8),
            "insert_handler_address": hex32(0x089D9920),
            "debug_start_address": hex32(0x084EF81C),
            "evaluated_before_normal_recognition_publication": True,
            "debug_start_argument": 2,
            "wait": {
                "semaphore_create_address": hex32(0x082097D8),
                "semaphore_wait_address": hex32(0x082098B8),
                "timeout": -1,
                "handle_published_outside_handler": False,
            },
            "normal_recognition_publication_reached": False,
        },
        "cdc_transport": {
            "driver_description": "Custom Chip USB function driver",
            "driver_init_address": hex32(0x084ECE70),
            "tasks": [
                {"name": "tCdcEvtChk", "entry": hex32(0x084F0584)},
                {"name": "tCdcSigWatch", "entry": hex32(0x084F04F4)},
            ],
            "tty_path": "/tyCo/usb",
            "tty_open_call": "open(\"/tyCo/usb\", 2, 0)",
            "global_standard_descriptors": [0, 1, 2],
            "log_descriptor_redirected": True,
            "redirect_mask": "0x0f",
            "transport_class": "interactive USB CDC TTY",
            "stock_file_loader_in_reviewed_chain": False,
        },
        "console_binding": {
            "prompt": "xanavi>",
            "registry_record_size_bytes": 8,
            "shared_registry_commands_verified_here": [
                spec.name for spec in COMMAND_SPECS
            ],
            "static_transport_binding": (
                "The USB TTY descriptor is assigned to process-global stdin, stdout, "
                "stderr, and the log sink used by the existing application console."
            ),
            "runtime_host_session_verified": False,
        },
        "usbrb": {
            "registry_entry_file_offset": hex_offset(0x01F4E350),
            "handler_address": hex32(0x084EF8C0),
            "options": {
                "0": {
                    "label": "Reboot(MapRenew)",
                    "restart_adapter_argument": 2,
                },
                "1": {
                    "label": "Reboot(BeatJam)",
                    "restart_adapter_argument": 1,
                },
                "2": {"label": "Start of USB Debug"},
                "9": {"label": "USB LSI Reg Show"},
                "10": {"label": "USB Log Start"},
            },
            "restart_adapter_address": hex32(0x082CAEB0),
            "system_reboot_request_address": hex32(0x082BE0E4),
            "reboot_condition": (
                "The mode-preparation call must return 0; adapter arguments 1 through "
                "3 then invoke the full system reboot requester."
            ),
        },
        "lifecycle": {
            "debug_state_address": hex32(USB_DEBUG_STATE_ADDRESS),
            "direct_state_pointer_occurrences": [
                hex_offset(offset) for offset in state_pointer_offsets
            ],
            "direct_state_reset_found": False,
            "cdc_task_termination_event": f"0x{USB_CDC_TERMINATION_EVENT:04x}",
            "termination_literals": termination_literals,
            "usb_manager_waits_indefinitely": True,
            "stock_return_to_mass_storage_found": False,
            "boundary": (
                "CDC link events can be serviced, but the reviewed APP path does not "
                "clear its debug state, release the USB Manager marker wait, or resume "
                "normal /x recognition. A system reboot is the verified exit path."
            ),
        },
        "development_role": {
            "suitable_for": [
                "interactive diagnostics",
                "existing console commands",
                "unchecked direct RAM staging and function calls",
                "controlled full-system reboot",
            ],
            "not_suitable_for": [
                "simultaneous /x mass-storage reads",
                "stock filesystem-level APP or module file transfer",
            ],
            "incremental_reload_boundary": (
                "Normal USB mass storage remains the stock filesystem source. The "
                "separate CDC session can stage bytes in RAM with m and invoke an "
                "explicit checked loader entry with call, but no such safe stock "
                "loader protocol is present. The session ends with reboot."
            ),
        },
    }


def sh_bra_target(instruction_address: int, opcode: int) -> int:
    if opcode & 0xF000 != 0xA000:
        raise AppImageError(f"opcode 0x{opcode:04x} is not SH-4 bra")
    displacement = opcode & 0x0FFF
    if displacement & 0x0800:
        displacement -= 0x1000
    return instruction_address + 4 + displacement * 2


def verify_vehicle_label_trace(
    data: bytes,
    mapping: AddressMap,
    spec: VehicleLabelTraceSpec,
) -> dict[str, Any]:
    load_address = mapping.offset_to_address(spec.comparison_load_offset, 2)
    load_opcode = read_u16(data, spec.comparison_load_offset)
    constant_address = pc_relative_word_literal_address(load_address, load_opcode)
    constant_offset = mapping.address_to_offset(constant_address, 2)
    constant = read_u16(data, constant_offset)
    if constant != spec.value:
        raise AppImageError(
            f"vehicle comparison constant mismatch: expected 0x{spec.value:04x}, "
            f"got 0x{constant:04x}"
        )

    expected_comparison_tail = (0x3910, 0x8F02, 0x3917)
    for index, expected in enumerate(expected_comparison_tail, start=1):
        offset = spec.comparison_load_offset + index * 2
        actual = read_u16(data, offset)
        if actual != expected:
            raise AppImageError(
                f"vehicle comparison opcode mismatch at {hex_offset(offset)}"
            )

    branch_opcode = read_u16(data, spec.equal_branch_offset)
    branch_address = mapping.offset_to_address(spec.equal_branch_offset, 2)
    branch_target = sh_bra_target(branch_address, branch_opcode)
    expected_target = mapping.offset_to_address(spec.equal_target_offset, 8)
    if branch_target != expected_target:
        raise AppImageError("vehicle equality branch target mismatch")
    if read_u16(data, spec.equal_branch_offset + 2) != 0x0009:
        raise AppImageError("vehicle equality branch delay slot is not nop")

    if read_u16(data, spec.equal_target_offset) & 0xF000 != 0xD000:
        raise AppImageError("vehicle equality target does not load a call address")
    label_load_opcode = read_u16(data, spec.label_load_offset)
    label_load_address = mapping.offset_to_address(spec.label_load_offset, 2)
    label_pointer_address = pc_relative_long_literal_address(
        label_load_address, label_load_opcode
    )
    label_pointer_offset = mapping.address_to_offset(label_pointer_address, 4)
    label_address = read_u32(data, label_pointer_offset)
    label_offset = mapping.address_to_offset(label_address, len(spec.label) + 1)
    if data[label_offset : label_offset + len(spec.label) + 1] != (
        spec.label.encode("ascii") + b"\x00"
    ):
        raise AppImageError("vehicle equality label pointer mismatch")
    if read_u16(data, spec.label_load_offset + 2) != 0x410B:
        raise AppImageError("vehicle equality target does not call its formatter")
    if read_u16(data, spec.label_load_offset + 4) != 0x0009:
        raise AppImageError("vehicle label formatter delay slot is not nop")

    return {
        "compared_value": f"0x{spec.value:04x}",
        "comparison_load_address": hex32(load_address),
        "comparison_load_file_offset": hex_offset(spec.comparison_load_offset),
        "constant_address": hex32(constant_address),
        "constant_file_offset": hex_offset(constant_offset),
        "equal_path_target_address": hex32(branch_target),
        "equal_path_target_file_offset": hex_offset(spec.equal_target_offset),
        "label_pointer_address": hex32(label_pointer_address),
        "label_pointer_file_offset": hex_offset(label_pointer_offset),
        "label_address": hex32(label_address),
        "label_file_offset": hex_offset(label_offset),
        "label": spec.label,
    }


def analyze_console_evidence(
    path: Path,
    record: dict[str, Any],
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> dict[str, Any]:
    data, actual_sha256 = verify_input(path, record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    for text in ABSENT_ASCII:
        if text.encode("ascii") in data:
            raise AppImageError(f"unexpected supposedly absent ASCII text: {text}")
    command_table = verify_command_table(data, mapping)
    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
        },
        "mapping_base_address": hex32(mapping.base_address),
        "observed_strings": verify_strings(data, mapping),
        "absent_ascii": list(ABSENT_ASCII),
        "command_registry": command_table,
        "selected_command_registry": [
            verify_command(data, mapping, spec) for spec in COMMAND_SPECS
        ],
        "console_command_abi": verify_console_command_abi(
            data, mapping, command_table
        ),
        "usb_debug_console": verify_usb_debug_console(data, mapping),
        "mfd_metric_identifiers": verify_tokens(data, mapping, MFD_METRIC_SPECS),
        "mfd_can_getter_names": verify_mfd_can_getters(data, mapping),
        "vehicle_type_label_trace": verify_vehicle_label_trace(
            data, mapping, VEHICLE_4244_TRACE
        ),
        "interpretation_limits": [
            "The USB CDC descriptor binding statically reaches the common console transport, but host enumeration and an interactive hardware session remain unverified.",
            "The complete common registry contains direct RAM write, display, and arbitrary-call commands, but no checked file or binary-transfer protocol for project artifacts.",
            "The direct memory commands have no address validation, checksum framing, flow control, or automatic cache synchronization.",
            "No reviewed stock path returns from USB function mode to /x mass-storage recognition without a system reboot.",
            "Metric identifiers are not statically paired with individual CAN getters here.",
            "CAN getter names do not establish frame layouts, scaling, or vehicle availability.",
            "The static 0x4244 label path does not assign a display label to 0x5245; its independent task gate is covered by app-mfd-activation-evidence.json.",
            "No BOT.BIN file is present in the verified HDD1 active-file manifest.",
            "Electrical pin levels and hardware behavior are outside this software report.",
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the expected APP.BIN size and SHA-256",
    )
    parser.add_argument(
        "--manifest-path",
        default=DEFAULT_MANIFEST_PATH,
        help=f"logical manifest path (default: {DEFAULT_MANIFEST_PATH})",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        record = load_manifest_record(args.manifest, args.manifest_path)
        report = analyze_console_evidence(args.app, record, args.manifest_path)
        if args.output:
            write_report(args.output, report)
        else:
            json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
    except AppImageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

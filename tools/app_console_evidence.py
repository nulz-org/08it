"""Verify APP.BIN evidence related to the 08IT console and MFD report."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_console_evidence.specs import (
    ABSENT_ASCII,
    CALL_TARGET_ARGUMENT_LOCATIONS,
    COMMAND_SPECS,
    COMMAND_TABLE_SPEC,
    CONSOLE_COMMAND_CODE_REGIONS,
    MFD_CAN_CONTEXT_SUFFIXES,
    MFD_CAN_GETTER_SPECS,
    MFD_METRIC_SPECS,
    SCHEMA_VERSION,
    STRING_SPECS,
    USB_CDC_TERMINATION_EVENT,
    USB_CDC_TERMINATION_LITERAL_OFFSETS,
    USB_CONSOLE_CODE_REGIONS,
    USB_CONSOLE_LITERALS,
    USB_DEBUG_STATE_ADDRESS,
    USB_DEBUG_STATE_POINTER_OFFSETS,
    VEHICLE_4244_TRACE,
    CodeRegionSpec,
    CommandSpec,
    CommandTableSpec,
    LiteralSpec,
    StringSpec,
    TokenSpec,
    VehicleLabelTraceSpec,
)
from tools._app_console_evidence.verifiers import (
    ascii_token_offsets,
    read_nul_ascii,
    sh_bra_target,
    terminated_ascii_offsets,
    u32_value_offsets,
    verify_code_regions,
    verify_command,
    verify_command_table,
    verify_console_command_abi,
    verify_literals,
    verify_mfd_can_getters,
    verify_strings,
    verify_tokens,
    verify_usb_debug_console,
    verify_vehicle_label_trace,
)
from tools.app_image import (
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

__all__ = [
    "ABSENT_ASCII",
    "CALL_TARGET_ARGUMENT_LOCATIONS",
    "COMMAND_SPECS",
    "COMMAND_TABLE_SPEC",
    "CONSOLE_COMMAND_CODE_REGIONS",
    "MFD_CAN_CONTEXT_SUFFIXES",
    "MFD_CAN_GETTER_SPECS",
    "MFD_METRIC_SPECS",
    "SCHEMA_VERSION",
    "STRING_SPECS",
    "USB_CDC_TERMINATION_EVENT",
    "USB_CDC_TERMINATION_LITERAL_OFFSETS",
    "USB_CONSOLE_CODE_REGIONS",
    "USB_CONSOLE_LITERALS",
    "USB_DEBUG_STATE_ADDRESS",
    "USB_DEBUG_STATE_POINTER_OFFSETS",
    "VEHICLE_4244_TRACE",
    "CodeRegionSpec",
    "CommandSpec",
    "CommandTableSpec",
    "LiteralSpec",
    "StringSpec",
    "TokenSpec",
    "VehicleLabelTraceSpec",
    "analyze_console_evidence",
    "ascii_token_offsets",
    "hex32",
    "hex_offset",
    "main",
    "parse_args",
    "pc_relative_long_literal_address",
    "pc_relative_word_literal_address",
    "read_nul_ascii",
    "read_u16",
    "read_u32",
    "sh_bra_target",
    "terminated_ascii_offsets",
    "u32_value_offsets",
    "verify_code_regions",
    "verify_command",
    "verify_command_table",
    "verify_console_command_abi",
    "verify_literals",
    "verify_mfd_can_getters",
    "verify_strings",
    "verify_tokens",
    "verify_usb_debug_console",
    "verify_vehicle_label_trace",
]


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
        "console_command_abi": verify_console_command_abi(data, mapping, command_table),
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

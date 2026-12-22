"""Verification helpers for APP.BIN console commands, USB CDC, and MFD evidence."""

from __future__ import annotations

import hashlib
from typing import Any

from tools._app_console_evidence.specs import (
    CALL_TARGET_ARGUMENT_LOCATIONS,
    COMMAND_SPECS,
    COMMAND_TABLE_SPEC,
    CONSOLE_COMMAND_CODE_REGIONS,
    MFD_CAN_CONTEXT_SUFFIXES,
    MFD_CAN_GETTER_SPECS,
    STRING_SPECS,
    USB_CDC_TERMINATION_EVENT,
    USB_CDC_TERMINATION_LITERAL_OFFSETS,
    USB_CONSOLE_CODE_REGIONS,
    USB_CONSOLE_LITERALS,
    USB_DEBUG_STATE_ADDRESS,
    USB_DEBUG_STATE_POINTER_OFFSETS,
    CodeRegionSpec,
    CommandSpec,
    CommandTableSpec,
    LiteralSpec,
    TokenSpec,
    VehicleLabelTraceSpec,
)
from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    pc_relative_long_literal_address,
    pc_relative_word_literal_address,
    read_u16,
    read_u32,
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
    for spec, record in zip(specs, records, strict=True):
        if len(spec.expected_offsets) != len(MFD_CAN_CONTEXT_SUFFIXES):
            raise AppImageError(
                f"MFD CAN getter {spec.token} must have ELSE and LOSS contexts"
            )
        contexts = []
        for offset, suffix in zip(
            spec.expected_offsets, MFD_CAN_CONTEXT_SUFFIXES, strict=True
        ):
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
        raise AppImageError(f"command name mismatch at {hex_offset(spec.name_offset)}")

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
        raise AppImageError(f"unterminated ASCII string at {hex_offset(offset)}")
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
    table_sha256 = hashlib.sha256(data[spec.start_offset : table_end]).hexdigest()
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
                raise AppImageError(f"early command terminator at index {index}")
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
        "code_regions": verify_code_regions(data, mapping, USB_CONSOLE_CODE_REGIONS),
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
            "tty_open_call": 'open("/tyCo/usb", 2, 0)',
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

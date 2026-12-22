"""Binary region, literal, table, string, task, and branch verification primitives."""

from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING, Any

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    load_manifest_record,
    read_u16,
    read_u32,
)

from .constants import (
    LANGUAGE_STAGE_HANDLER_ADDRESS,
    LANGUAGE_STAGE_POINTER_ADDRESS,
    LANGUAGE_STAGE_POINTER_OFFSET,
    MASK32,
    SH4_BRA_OPCODE,
    SH4_BSR_OPCODE,
    SH4_PC_RELATIVE_DISPLACEMENT_BITS,
)
from .models_state import pld_mode_sequence_state_ids
from .tables_pld_states import (
    PLD_COMPONENT_HANDLER_TABLE,
    PLD_STATE_NAME_TABLE,
    PLD_STATES,
)
from .tables_sys_load import (
    SYS_LOAD_STATE_NAME_TABLE_ADDRESS,
    SYS_LOAD_STATE_NAMES,
)

if TYPE_CHECKING:
    from pathlib import Path

    from .specs import (
        DeviceTransitionSpec,
        LiteralSpec,
        PldModeSequenceSpec,
        RegionSpec,
        StringSpec,
        TaskSpec,
        U32TableSpec,
    )


def verify_region(data: bytes, mapping: AddressMap, spec: RegionSpec) -> dict[str, Any]:
    offset = mapping.address_to_offset(spec.address, spec.size_bytes)
    actual = hashlib.sha256(data[offset : offset + spec.size_bytes]).hexdigest()
    if actual != spec.sha256:
        raise AppImageError(
            f"region mismatch for {spec.identifier}: expected {spec.sha256}, got {actual}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "size_bytes": spec.size_bytes,
        "sha256": actual,
    }


def verify_literal(
    data: bytes, mapping: AddressMap, spec: LiteralSpec
) -> dict[str, Any]:
    offset = mapping.address_to_offset(spec.address, spec.width)
    if spec.width == 1:
        actual = data[offset]
    elif spec.width == 2:
        actual = read_u16(data, offset)
    elif spec.width == 4:
        actual = read_u32(data, offset)
    else:
        raise AppImageError(
            f"unsupported literal width for {spec.identifier}: {spec.width}"
        )
    if actual != spec.expected:
        raise AppImageError(
            f"literal mismatch for {spec.identifier} at {hex32(spec.address)}: "
            f"expected 0x{spec.expected:0{spec.width * 2}x}, "
            f"got 0x{actual:0{spec.width * 2}x}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "width_bytes": spec.width,
        "value": f"0x{actual:0{spec.width * 2}x}",
    }


def verify_u32_table(
    data: bytes,
    mapping: AddressMap,
    spec: U32TableSpec,
) -> dict[str, Any]:
    size_bytes = len(spec.values) * 4
    offset = mapping.address_to_offset(spec.address, size_bytes)
    actual = tuple(
        read_u32(data, offset + index * 4) for index in range(len(spec.values))
    )
    if actual != spec.values:
        raise AppImageError(
            f"table mismatch for {spec.identifier} at {hex32(spec.address)}: "
            f"expected {spec.values}, got {actual}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "values": [hex32(value) for value in actual],
    }


def verify_pld_state_table(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    state_table = verify_u32_table(data, mapping, PLD_STATE_NAME_TABLE)
    component_handlers = verify_u32_table(data, mapping, PLD_COMPONENT_HANDLER_TABLE)
    records = []
    for state in PLD_STATES:
        expected = state.name.encode("ascii") + b"\x00"
        name_offset = mapping.address_to_offset(state.name_address, len(expected))
        if data[name_offset : name_offset + len(expected)] != expected:
            raise AppImageError(f"PLD state name mismatch for state {state.state_id}")
        handler = None
        if state.component_id is not None:
            handler = PLD_COMPONENT_HANDLER_TABLE.values[state.component_id]
        records.append(
            {
                "state_id": state.state_id,
                "id": state.identifier,
                "component_id": state.component_id,
                "role": state.role,
                "name": state.name,
                "name_address": hex32(state.name_address),
                "name_file_offset": hex_offset(name_offset),
                "component_handler_address": None
                if handler is None
                else hex32(handler),
            }
        )
    return {
        "states": records,
        "state_name_table": state_table,
        "component_handler_table": component_handlers,
    }


def verify_pld_mode_sequences(
    data: bytes,
    mapping: AddressMap,
    directory: U32TableSpec,
    mode_sequences: tuple[PldModeSequenceSpec, ...],
) -> dict[str, Any]:
    if tuple(mode.mode for mode in mode_sequences) != tuple(range(6)):
        raise AppImageError(f"noncanonical PLD mode set for {directory.identifier}")
    directory_report = verify_u32_table(data, mapping, directory)
    sequence_reports = []
    seen_addresses = set()
    modes = []
    for mode in mode_sequences:
        state_ids = pld_mode_sequence_state_ids(mode_sequences, mode.mode)
        sequence = mode.sequence
        event_tables = () if sequence is None else sequence.values[1::2]
        if any(not 0 <= state_id < len(PLD_STATES) for state_id in state_ids):
            raise AppImageError(f"invalid state in PLD mode {mode.mode}")
        if sequence is not None and sequence.address not in seen_addresses:
            sequence_reports.append(verify_u32_table(data, mapping, sequence))
            seen_addresses.add(sequence.address)
        modes.append(
            {
                "mode": mode.mode,
                "sequence_table": None if sequence is None else sequence.identifier,
                "sequence_address": None
                if sequence is None
                else hex32(sequence.address),
                "sequence_size_bytes": 0
                if sequence is None
                else len(sequence.values) * 4,
                "state_ids": list(state_ids),
                "states": [PLD_STATES[state_id].identifier for state_id in state_ids],
                "event_table_addresses": [hex32(address) for address in event_tables],
            }
        )
    return {
        "directory": directory_report,
        "modes": modes,
        "sequence_tables": sequence_reports,
    }


def verify_u32_word_occurrences(
    data: bytes,
    mapping: AddressMap,
    identifier: str,
    value: int,
    expected_addresses: tuple[int, ...],
) -> dict[str, Any]:
    needle = struct.pack("<I", value)
    offsets = []
    cursor = 0
    while True:
        offset = data.find(needle, cursor)
        if offset < 0:
            break
        offsets.append(offset)
        cursor = offset + 1
    actual_addresses = tuple(mapping.base_address + offset for offset in offsets)
    if actual_addresses != expected_addresses:
        raise AppImageError(
            f"word occurrence mismatch for {identifier}: "
            f"expected {expected_addresses}, got {actual_addresses}"
        )
    return {
        "id": identifier,
        "value": hex32(value),
        "addresses": [hex32(address) for address in actual_addresses],
        "file_offsets": [
            hex_offset(address - mapping.base_address) for address in actual_addresses
        ],
    }


def verify_sys_load_state_names(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    records = []
    for index, (expected_pointer, expected_name) in enumerate(SYS_LOAD_STATE_NAMES):
        pointer_address = SYS_LOAD_STATE_NAME_TABLE_ADDRESS + index * 8
        pointer_offset = mapping.address_to_offset(pointer_address, 4)
        actual_pointer = read_u32(data, pointer_offset)
        if actual_pointer != expected_pointer:
            raise AppImageError(
                f"state-name pointer mismatch for index {index}: "
                f"expected {hex32(expected_pointer)}, got {hex32(actual_pointer)}"
            )
        expected = expected_name.encode("ascii") + b"\x00"
        name_offset = mapping.address_to_offset(actual_pointer, len(expected))
        if data[name_offset : name_offset + len(expected)] != expected:
            raise AppImageError(f"state-name text mismatch for index {index}")
        record = {
            "state_index": index,
            "name": expected_name,
            "pointer_address": hex32(pointer_address),
            "pointer": hex32(actual_pointer),
            "file_offset": hex_offset(name_offset),
        }
        if index + 1 < len(SYS_LOAD_STATE_NAMES):
            successor = read_u32(data, pointer_offset + 4)
            if successor != index + 1:
                raise AppImageError(
                    f"state-name successor mismatch for index {index}: {successor}"
                )
            record["successor_state_index"] = successor
        records.append(record)
    return {
        "address": hex32(SYS_LOAD_STATE_NAME_TABLE_ADDRESS),
        "states": records,
        "layout": (
            "Each state-name pointer except the final one is followed by the next "
            "one-based state index."
        ),
    }


def verify_device_transition(
    data: bytes,
    mapping: AddressMap,
    spec: DeviceTransitionSpec,
) -> dict[str, Any]:
    call_offset = mapping.address_to_offset(spec.call_address, 2)
    if read_u16(data, call_offset) != 0x410B:
        raise AppImageError(
            f"expected JSR @r1 at {hex32(spec.call_address)} for {spec.identifier}"
        )

    literal_offset = mapping.address_to_offset(spec.target_literal_address, 4)
    actual_target = read_u32(data, literal_offset)
    if actual_target != spec.target_address:
        raise AppImageError(
            f"transition target mismatch for {spec.identifier}: "
            f"expected {hex32(spec.target_address)}, got {hex32(actual_target)}"
        )

    expected_selector = 0xE400 | spec.selected_device
    selector_records = []
    for address in spec.selector_addresses:
        offset = mapping.address_to_offset(address, 2)
        actual = read_u16(data, offset)
        if actual != expected_selector:
            raise AppImageError(
                f"device selector mismatch for {spec.identifier} at {hex32(address)}: "
                f"expected 0x{expected_selector:04x}, got 0x{actual:04x}"
            )
        selector_records.append(
            {
                "address": hex32(address),
                "file_offset": hex_offset(offset),
                "instruction_word": f"0x{actual:04x}",
            }
        )

    return {
        "id": spec.identifier,
        "call_address": hex32(spec.call_address),
        "call_file_offset": hex_offset(call_offset),
        "target_literal_address": hex32(spec.target_literal_address),
        "target_address": hex32(spec.target_address),
        "selected_device": spec.selected_device,
        "selector_instructions": selector_records,
    }


def verify_string(data: bytes, mapping: AddressMap, spec: StringSpec) -> dict[str, Any]:
    expected = spec.text.encode("ascii") + b"\x00"
    actual = data[spec.offset : spec.offset + len(expected)]
    if actual != expected:
        raise AppImageError(
            f"string mismatch for {spec.identifier} at {hex_offset(spec.offset)}"
        )
    return {
        "id": spec.identifier,
        "category": spec.category,
        "text": spec.text,
        "address": hex32(mapping.offset_to_address(spec.offset, len(expected))),
        "file_offset": hex_offset(spec.offset),
    }


def verify_task(data: bytes, mapping: AddressMap, spec: TaskSpec) -> dict[str, Any]:
    expected = (spec.name_address, spec.control_address, spec.entry_address)
    actual = tuple(read_u32(data, spec.record_offset + index * 4) for index in range(3))
    if actual != expected:
        raise AppImageError(
            f"task record mismatch for {spec.name} at {hex_offset(spec.record_offset)}"
        )
    name_offset = mapping.address_to_offset(spec.name_address, len(spec.name) + 1)
    if (
        data[name_offset : name_offset + len(spec.name) + 1]
        != spec.name.encode("ascii") + b"\x00"
    ):
        raise AppImageError(f"task name mismatch for {spec.name}")
    mapping.address_to_offset(spec.entry_address, 2)
    return {
        "name": spec.name,
        "record_offset": hex_offset(spec.record_offset),
        "name_address": hex32(spec.name_address),
        "control_address": hex32(spec.control_address),
        "entry_address": hex32(spec.entry_address),
        "entry_file_offset": hex_offset(
            mapping.address_to_offset(spec.entry_address, 2)
        ),
    }


def verify_file_identity(
    path: Path,
    manifest_path: Path,
    logical_path: str,
) -> tuple[bytes, dict[str, Any]]:
    record = load_manifest_record(manifest_path, logical_path)
    try:
        data = path.read_bytes()
    except OSError as error:
        raise AppImageError(
            f"cannot read {logical_path} from {path}: {error}"
        ) from error
    if len(data) != record["size_bytes"]:
        raise AppImageError(
            f"size mismatch for {logical_path}: expected {record['size_bytes']}, got {len(data)}"
        )
    actual_sha256 = hashlib.sha256(data).hexdigest()
    if actual_sha256 != record["sha256"]:
        raise AppImageError(
            f"sha256 mismatch for {logical_path}: expected {record['sha256']}, got {actual_sha256}"
        )
    return data, {
        "path": logical_path,
        "size_bytes": len(data),
        "sha256": actual_sha256,
    }


def verify_language_stage_pointer(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    actual = read_u32(data, LANGUAGE_STAGE_POINTER_OFFSET)
    if actual != LANGUAGE_STAGE_HANDLER_ADDRESS:
        raise AppImageError(
            "language stage dispatch pointer mismatch at "
            + hex_offset(LANGUAGE_STAGE_POINTER_OFFSET)
        )
    actual_address = mapping.offset_to_address(LANGUAGE_STAGE_POINTER_OFFSET, 4)
    if actual_address != LANGUAGE_STAGE_POINTER_ADDRESS:
        raise AppImageError("language stage dispatch slot address mismatch")
    return {
        "slot_address": hex32(actual_address),
        "file_offset": hex_offset(LANGUAGE_STAGE_POINTER_OFFSET),
        "handler_address": hex32(actual),
        "handler_file_offset": hex_offset(mapping.address_to_offset(actual, 2)),
    }


def find_aligned_word_addresses(
    data: bytes,
    mapping: AddressMap,
    value: int,
) -> list[int]:
    """Return every naturally aligned image address whose stored word equals value."""
    pattern = struct.pack("<I", value & MASK32)
    hits: list[int] = []
    start = 0
    while True:
        index = data.find(pattern, start)
        if index < 0:
            break
        if index % 4 == 0:
            hits.append(mapping.offset_to_address(index, 4))
        start = index + 1
    return hits


def find_pc_relative_branch_sites(
    data: bytes,
    mapping: AddressMap,
    target_address: int,
) -> list[dict[str, Any]]:
    """Return every SH-4 bsr or bra site whose displacement reaches target_address."""
    reach = 1 << SH4_PC_RELATIVE_DISPLACEMENT_BITS
    span = reach + 0x10
    first = max(0, mapping.address_to_offset(target_address, 2) - span)
    last = min(
        mapping.size_bytes - 2, mapping.address_to_offset(target_address, 2) + span
    )
    sites: list[dict[str, Any]] = []
    for offset in range(first - (first % 2), last + 1, 2):
        word = read_u16(data, offset)
        opcode = word & 0xF000
        if opcode not in (SH4_BSR_OPCODE, SH4_BRA_OPCODE):
            continue
        displacement = word & (reach - 1)
        if displacement & (reach >> 1):
            displacement -= reach
        site_address = mapping.offset_to_address(offset, 2)
        if site_address + 4 + displacement * 2 != target_address:
            continue
        sites.append(
            {
                "address": hex32(site_address),
                "instruction": "bsr" if opcode == SH4_BSR_OPCODE else "bra",
            }
        )
    return sites


def verify_unreferenced_entry(
    data: bytes,
    mapping: AddressMap,
    identifier: str,
    address: int,
) -> dict[str, Any]:
    """Confirm that no literal pool or reachable branch selects the given entry."""
    pools = find_aligned_word_addresses(data, mapping, address)
    branches = find_pc_relative_branch_sites(data, mapping, address)
    if pools or branches:
        raise AppImageError(
            f"{identifier} at {hex32(address)} is referenced by "
            f"{len(pools)} literal pools and {len(branches)} branch sites"
        )
    return {
        "id": identifier,
        "address": hex32(address),
        "literal_pool_reference_count": 0,
        "pc_relative_branch_site_count": 0,
        "reachable_in_image": False,
    }

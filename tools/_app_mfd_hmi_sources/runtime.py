"""Runtime dispatch, setter verification, spec validation, and report analysis."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

from tools._app_mfd_hmi_sources.console_and_help import (
    address_offset,
    expect_u16,
    signed_u16,
    source_slot_address,
    verify_console_and_handler,
    verify_palette_help,
    verify_pc_long_load,
    verify_region,
    verify_source_help,
)
from tools._app_mfd_hmi_sources.slots import CONTENT_SLOTS
from tools._app_mfd_hmi_sources.specs import (
    DISPATCH_INDEX_MAXIMUM,
    DISPATCH_INDEX_MINIMUM,
    DISPATCH_TABLE_ADDRESS,
    EXPECTED_DISPATCH_TARGETS,
    EXPECTED_LAYOUT_RECORDS,
    INPUT_BEHAVIOR_DESCRIPTIONS,
    LAYOUT_RECORD_COUNT,
    LAYOUT_RECORD_SIZE,
    LAYOUT_TABLE_ADDRESS,
    PALETTE_HELP,
    PALETTE_SETTER_ADDRESS,
    REGIONS,
    RETRIEVAL_ADDRESS,
    RUNTIME_LAYOUT_TABLE_ADDRESS,
    SCHEMA_VERSION,
    SOURCE_HELP,
    SOURCE_MODE_OFFSET,
    SOURCE_SETTER_ADDRESS,
    SOURCE_SETTER_LITERAL_SLOTS,
    SOURCE_SLOT_COUNT,
    SOURCE_SLOT_SIZE,
    SOURCE_TABLE_BASE,
    SOURCE_TABLE_LITERAL_SLOTS,
    SOURCE_VALUE0_OFFSET,
    SOURCE_VALUE1_OFFSET,
    PcLongLoadSpec,
)
from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    read_u16,
    read_u32,
    sh_conditional_branch_target,
    verify_input,
)

if TYPE_CHECKING:
    from pathlib import Path


def verify_source_setter(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    table_load = verify_pc_long_load(
        data,
        mapping,
        PcLongLoadSpec(
            0x091E58DC, 3, 0x091E5900, SOURCE_TABLE_BASE, "source table base load"
        ),
    )
    expect_u16(data, mapping, 0x091E58DE, 0xE20C, "source slot size")
    expect_u16(data, mapping, 0x091E58E0, 0x0427, "source index multiplication")
    expect_u16(data, mapping, 0x091E58E4, 0x0316, "source mode store")
    expect_u16(data, mapping, 0x091E58E8, 0x8802, "input mode comparison")
    expect_u16(data, mapping, 0x091E58F4, 0x0166, "source value0 store")
    expect_u16(data, mapping, 0x091E58F8, 0x0176, "source value1 store")
    return {
        "address": hex32(SOURCE_SETTER_ADDRESS),
        "table_base_load": table_load,
        "slot_count": SOURCE_SLOT_COUNT,
        "slot_size_bytes": SOURCE_SLOT_SIZE,
        "fields": [
            {"offset": SOURCE_MODE_OFFSET, "name": "mode", "size_bytes": 4},
            {"offset": SOURCE_VALUE0_OFFSET, "name": "value0", "size_bytes": 4},
            {"offset": SOURCE_VALUE1_OFFSET, "name": "value1", "size_bytes": 4},
        ],
        "write_contract": (
            "mode is always stored; value0 and value1 are stored only when "
            "the internal mode equals 2"
        ),
        "publication_order": [
            "mode",
            "value0 when internal mode equals 2",
            "value1 when internal mode equals 2",
        ],
        "synchronization": (
            "the setter contains no lock, queue operation, or critical-section call"
        ),
    }


def find_u32_occurrence_addresses(
    data: bytes,
    mapping: AddressMap,
    value: int,
) -> tuple[int, ...]:
    needle = struct.pack("<I", value)
    offsets = []
    start = 0
    while True:
        offset = data.find(needle, start)
        if offset < 0:
            break
        offsets.append(offset)
        start = offset + 1
    return tuple(mapping.offset_to_address(offset, 4) for offset in offsets)


def verify_direct_reference_inventory(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    inventories = []
    for identifier, value, expected_slots in (
        (
            "source_setter_address",
            SOURCE_SETTER_ADDRESS,
            SOURCE_SETTER_LITERAL_SLOTS,
        ),
        (
            "source_table_base",
            SOURCE_TABLE_BASE,
            SOURCE_TABLE_LITERAL_SLOTS,
        ),
    ):
        actual_slots = find_u32_occurrence_addresses(data, mapping, value)
        if actual_slots != expected_slots:
            raise AppImageError(f"{identifier} direct literal inventory mismatch")
        inventories.append(
            {
                "id": identifier,
                "value": hex32(value),
                "literal_slots": [hex32(address) for address in actual_slots],
                "file_offsets": [
                    hex_offset(address_offset(mapping, address, 4))
                    for address in actual_slots
                ],
            }
        )
    return {
        "encoding": "exact little-endian 32-bit values across APP.BIN",
        "inventories": inventories,
        "limit": (
            "this inventory does not exclude an address assembled at runtime "
            "or reached through an unrecognized alias"
        ),
    }


def verify_tail_input_paths(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    mode2_zero_records = []
    for (
        internal_index,
        entry_address,
        destination_register,
        literal_address,
        mode_load_address,
        mode_load_opcode,
        compare_address,
        branch_address,
        branch_opcode,
        zero_target,
    ) in (
        (
            25,
            0x091E51C8,
            2,
            0x091E5364,
            0x091E51D0,
            0x002E,
            0x091E51D2,
            0x091E51D4,
            0x89F6,
            0x091E51C4,
        ),
        (
            27,
            0x091E53B0,
            2,
            0x091E5580,
            0x091E53B8,
            0x002E,
            0x091E53BA,
            0x091E53BC,
            0x89C4,
            0x091E5348,
        ),
        (
            28,
            0x091E5472,
            2,
            0x091E5580,
            0x091E547A,
            0x002E,
            0x091E547C,
            0x091E547E,
            0x89F6,
            0x091E546E,
        ),
    ):
        table_load = verify_pc_long_load(
            data,
            mapping,
            PcLongLoadSpec(
                entry_address,
                destination_register,
                literal_address,
                SOURCE_TABLE_BASE,
                f"tail slot {internal_index} source table load",
            ),
        )
        expect_u16(
            data,
            mapping,
            mode_load_address,
            mode_load_opcode,
            f"tail slot {internal_index} mode load",
        )
        expect_u16(
            data,
            mapping,
            compare_address,
            0x8802,
            f"tail slot {internal_index} input-mode comparison",
        )
        actual_branch_opcode = expect_u16(
            data,
            mapping,
            branch_address,
            branch_opcode,
            f"tail slot {internal_index} zero-result branch",
        )
        if (
            sh_conditional_branch_target(branch_address, actual_branch_opcode)
            != zero_target
        ):
            raise AppImageError(
                f"tail slot {internal_index} zero-result target mismatch"
            )
        mode2_zero_records.append(
            {
                "internal_index": internal_index,
                "external_id": internal_index + 1,
                "entry_address": hex32(entry_address),
                "source_table_load": table_load,
                "mode_comparison_address": hex32(compare_address),
                "zero_result_target": hex32(zero_target),
            }
        )

    mode30_table_load = verify_pc_long_load(
        data,
        mapping,
        PcLongLoadSpec(
            0x091E5614,
            1,
            0x091E5700,
            SOURCE_TABLE_BASE,
            "tail slot 29 source table load",
        ),
    )
    for address, opcode, description in (
        (0x091E561C, 0x021E, "mode load"),
        (0x091E561E, 0xE102, "mode limit"),
        (0x091E5620, 0x3217, "mode greater-than comparison"),
        (0x091E5622, 0x8D01, "invalid-mode branch"),
        (0x091E5624, 0x4215, "positive-mode comparison"),
        (0x091E5626, 0x894C, "zero-result branch"),
    ):
        expect_u16(data, mapping, address, opcode, f"tail slot 29 {description}")
    if sh_conditional_branch_target(0x091E5622, 0x8D01) != 0x091E5628:
        raise AppImageError("tail slot 29 invalid-mode target mismatch")
    if sh_conditional_branch_target(0x091E5626, 0x894C) != 0x091E56C2:
        raise AppImageError("tail slot 29 zero-result target mismatch")
    mode2_zero_records.append(
        {
            "internal_index": 29,
            "external_id": 30,
            "entry_address": hex32(0x091E5614),
            "source_table_load": mode30_table_load,
            "mode_comparison_address": hex32(0x091E5620),
            "zero_result_target": hex32(0x091E56C2),
        }
    )

    circuit_global_load = verify_pc_long_load(
        data,
        mapping,
        PcLongLoadSpec(
            0x091E569E, 1, 0x091E571C, 0x0A17087C, "circuit-mode global load"
        ),
    )
    expect_u16(data, mapping, 0x091E56A0, 0xA00F, "circuit-mode result branch")
    expect_u16(data, mapping, 0x091E56A2, 0x6B12, "circuit-mode global read")

    return {
        "mode2_zero_paths": mode2_zero_records,
        "source_table_bypass_indices": [24, 26, 30, 31, 32],
        "circuit_mode": {
            "internal_index": 32,
            "external_id": 33,
            "entry_address": hex32(0x091E569E),
            "global_address": hex32(0x0A17087C),
            "global_load": circuit_global_load,
        },
    }


def verify_palette_setter(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    compiled_table_load = verify_pc_long_load(
        data,
        mapping,
        PcLongLoadSpec(
            0x091E5932,
            0,
            0x091E5A54,
            LAYOUT_TABLE_ADDRESS,
            "compiled palette table load",
        ),
    )
    runtime_table_load = verify_pc_long_load(
        data,
        mapping,
        PcLongLoadSpec(
            0x091E593E,
            9,
            0x091E5A58,
            RUNTIME_LAYOUT_TABLE_ADDRESS,
            "runtime palette table load",
        ),
    )
    expect_u16(data, mapping, 0x091E5924, 0xED20, "palette record size")
    expect_u16(data, mapping, 0x091E5926, 0xEC06, "maximum palette index")
    expect_u16(data, mapping, 0x091E5928, 0xEB0B, "compiled scene count")
    return {
        "address": hex32(PALETTE_SETTER_ADDRESS),
        "compiled_table_load": compiled_table_load,
        "runtime_table_load": runtime_table_load,
        "compiled_record_count": LAYOUT_RECORD_COUNT,
        "compiled_record_size_bytes": LAYOUT_RECORD_SIZE,
        "record_fields": [
            {"word_index": 0, "name": "scene_number"},
            {
                "word_indices": [1, 7],
                "name": "seven_internal_content_indices",
            },
        ],
        "argument_contract": {
            "scene_number": "unchanged signed 16-bit argument",
            "palette_index": "one-based console value minus 1",
            "internal_content_index": "one-based external content ID minus 1",
        },
    }


def decode_dispatch_table(data: bytes, mapping: AddressMap) -> list[int]:
    targets = []
    for index in range(DISPATCH_INDEX_MINIMUM, DISPATCH_INDEX_MAXIMUM + 1):
        table_offset = (index - DISPATCH_INDEX_MINIMUM) * 2
        word = read_u16(
            data,
            address_offset(mapping, DISPATCH_TABLE_ADDRESS + table_offset, 2),
        )
        targets.append(DISPATCH_TABLE_ADDRESS + signed_u16(word))
    if tuple(targets) != EXPECTED_DISPATCH_TARGETS:
        raise AppImageError("HMI retrieval dispatch table mismatch")
    return targets


def decode_layout_table(data: bytes, mapping: AddressMap) -> list[tuple[int, ...]]:
    records = []
    for index in range(LAYOUT_RECORD_COUNT):
        address = LAYOUT_TABLE_ADDRESS + index * LAYOUT_RECORD_SIZE
        offset = address_offset(mapping, address, LAYOUT_RECORD_SIZE)
        records.append(struct.unpack_from("<8I", data, offset))
    if tuple(records) != EXPECTED_LAYOUT_RECORDS:
        raise AppImageError("compiled HMI layout table mismatch")
    return records


def verify_dispatch_and_tables(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    targets = decode_dispatch_table(data, mapping)
    layouts = decode_layout_table(data, mapping)
    source_offset = address_offset(
        mapping,
        SOURCE_TABLE_BASE,
        SOURCE_SLOT_COUNT * SOURCE_SLOT_SIZE,
    )
    source_bytes = data[
        source_offset : source_offset + SOURCE_SLOT_COUNT * SOURCE_SLOT_SIZE
    ]
    if any(source_bytes):
        raise AppImageError("initial HMI source table is not all zero")

    content_records = []
    for slot in CONTENT_SLOTS:
        actual_target = targets[slot.internal_index - DISPATCH_INDEX_MINIMUM]
        if actual_target != slot.dispatch_address:
            raise AppImageError(
                f"dispatch mismatch for internal HMI index {slot.internal_index}"
            )
        content_records.append(
            {
                "external_id": slot.external_id,
                "internal_index": slot.internal_index,
                "id": slot.identifier,
                "dispatch_address": hex32(slot.dispatch_address),
                "source_slot": {
                    "mode_address": hex32(source_slot_address(slot.internal_index)),
                    "value0_address": hex32(
                        source_slot_address(slot.internal_index, SOURCE_VALUE0_OFFSET)
                    ),
                    "value1_address": hex32(
                        source_slot_address(slot.internal_index, SOURCE_VALUE1_OFFSET)
                    ),
                },
                "input_behavior": slot.input_behavior,
                "input_behavior_description": INPUT_BEHAVIOR_DESCRIPTIONS[
                    slot.input_behavior
                ],
                "semantic_evidence": slot.semantic_evidence,
                "getval_requests": list(slot.getval_requests),
            }
        )

    dispatch_records = [
        {
            "internal_index": index,
            "external_id_if_one_based": index + 1,
            "target_address": hex32(target),
        }
        for index, target in zip(
            range(DISPATCH_INDEX_MINIMUM, DISPATCH_INDEX_MAXIMUM + 1),
            targets,
            strict=True,
        )
    ]
    layout_records = [
        {
            "layout_id": record[0],
            "internal_content_indices": list(record[1:]),
            "one_based_content_ids": [value + 1 for value in record[1:]],
        }
        for record in layouts
    ]
    input_consumers = [
        record
        for record in content_records
        if record["input_behavior"] in ("scalar_u32", "packed_u16_pair")
    ]

    return {
        "retrieval_address": hex32(RETRIEVAL_ADDRESS),
        "dispatch_table_address": hex32(DISPATCH_TABLE_ADDRESS),
        "dispatch": dispatch_records,
        "reviewed_content_slots": content_records,
        "verified_input_value_consumers": {
            "count": len(input_consumers),
            "external_ids": [record["external_id"] for record in input_consumers],
            "scalar_external_ids": [
                record["external_id"]
                for record in input_consumers
                if record["input_behavior"] == "scalar_u32"
            ],
            "packed_pair_external_ids": [
                record["external_id"]
                for record in input_consumers
                if record["input_behavior"] == "packed_u16_pair"
            ],
        },
        "compiled_layouts": layout_records,
        "initial_source_table": {
            "base_address": hex32(SOURCE_TABLE_BASE),
            "size_bytes": len(source_bytes),
            "initial_state": "all 33 records contain mode=0, value0=0, value1=0",
            "default_mode": "V-CAN",
        },
    }


def validate_specs() -> None:
    if len(EXPECTED_DISPATCH_TARGETS) != 31:
        raise AppImageError("dispatch target declaration must contain 31 entries")
    if len(SOURCE_HELP) != 22 or [item.printed_id for item in SOURCE_HELP] != list(
        range(3, 25)
    ):
        raise AppImageError(
            "source help declaration must cover printed IDs 3 through 24"
        )
    if len(PALETTE_HELP) != len({item.external_id for item in PALETTE_HELP}):
        raise AppImageError("palette help IDs must be unique")
    indices = [item.internal_index for item in CONTENT_SLOTS]
    if indices != list(range(2, 33)):
        raise AppImageError(
            "reviewed HMI slots must cover internal indices 2 through 32"
        )
    if any(
        item.dispatch_address
        != EXPECTED_DISPATCH_TARGETS[item.internal_index - DISPATCH_INDEX_MINIMUM]
        for item in CONTENT_SLOTS
    ):
        raise AppImageError("content slot declarations disagree with dispatch targets")
    if set(INPUT_BEHAVIOR_DESCRIPTIONS) != {
        item.input_behavior for item in CONTENT_SLOTS
    }:
        raise AppImageError("input behavior descriptions are incomplete")


def analyze_app(
    path: Path,
    manifest_record: dict[str, Any],
    logical_path: str,
) -> dict[str, Any]:
    validate_specs()
    data, actual_sha256 = verify_input(path, manifest_record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    regions = [verify_region(data, mapping, spec) for spec in REGIONS]
    console = verify_console_and_handler(data, mapping)
    source_help = verify_source_help(data, mapping)
    palette_help = verify_palette_help(data, mapping)
    source_setter = verify_source_setter(data, mapping)
    direct_reference_inventory = verify_direct_reference_inventory(data, mapping)
    tail_input_paths = verify_tail_input_paths(data, mapping)
    palette_setter = verify_palette_setter(data, mapping)
    runtime = verify_dispatch_and_tables(data, mapping)

    source_ids = {entry.name: entry.printed_id for entry in SOURCE_HELP}
    palette_ids = {entry.name: entry.external_id for entry in PALETTE_HELP}
    direct_help_conflicts = []
    for name in ("HMI_MFD_ID_GEAR_POSITION", "HMI_MFD_ID_STEERING_ANGLE"):
        if source_ids[name] == palette_ids[name]:
            raise AppImageError(f"expected source-help conflict is absent for {name}")
        direct_help_conflicts.append(
            {
                "name": name,
                "mfd_p1_5_printed_id": source_ids[name],
                "mfd_p1_6_runtime_id": palette_ids[name],
                "runtime_internal_index": palette_ids[name] - 1,
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
            "mapping_base_address": hex32(mapping.base_address),
        },
        "verified_regions": regions,
        "console": console,
        "source_help": source_help,
        "runtime_palette_help": palette_help,
        "direct_help_conflicts": direct_help_conflicts,
        "source_override_table": source_setter,
        "direct_reference_inventory": direct_reference_inventory,
        "tail_input_paths": tail_input_paths,
        "palette_layout_contract": palette_setter,
        "runtime_retrieval": runtime,
        "findings": [
            (
                "The registered mfd console handler exposes p1=5 as a "
                "per-content source selector."
            ),
            (
                "User modes 1, 2, and 3 are stored as internal modes 0, 1, "
                "and 2: V-CAN, dummy data, and input value."
            ),
            (
                "The setter writes one of 33 twelve-byte RAM records at "
                "0x0a1709e0; input values are retained only for internal mode 2."
            ),
            (
                "The setter publishes mode before value0 and value1 and contains "
                "no internal synchronization operation."
            ),
            (
                "Most reviewed scalar gauges can return value0 directly, "
                "while vehicle speed and gear position pack the low halves of "
                "value0 and value1 into one 32-bit result."
            ),
            (
                "Distance-to-empty and the candidate GPS-clock slot bypass "
                "the source table; fuel efficiency and smart graph return zero "
                "in input-value mode."
            ),
            (
                "The p1=5 help is stale from at least gear position onward: "
                "p1=6 and the compiled layouts use gear ID 21 and steering ID "
                "22, not 20 and 21."
            ),
            (
                "The p1=6 help prints a content range of 1 through 26 but "
                "emits circuit-mode ID 33 on the same path."
            ),
            (
                "External IDs 26 through 33 expose no additional Input Value "
                "consumer: IDs 26, 28, 29, and 30 return zero in that mode; "
                "IDs 27, 31, and 32 bypass the table; ID 33 returns a global."
            ),
            (
                "The exact source-setter address occurs once as a direct 32-bit "
                "literal in the mfd handler. Every exact source-table-base literal "
                "is inside the retrieval function or setter."
            ),
            (
                "This mechanism can feed existing HMI content formats without "
                "adding a CAN subscription or a new visual gauge definition."
            ),
        ],
        "engineering_consequences": {
            "existing_visuals": (
                "Nineteen external IDs have a verified Input Value consumer: "
                "17 scalar slots and the packed vehicle-speed and gear slots."
            ),
            "arbitrary_can": (
                "The source override does not register or decode a new CAN identifier. "
                "A separate bridge, reused decoder/current-data path, or CAN-manager patch "
                "is still required."
            ),
            "new_gauge": (
                "Adding a new gauge type or layout remains a separate HMI/resource change; "
                "the verified path selects sources for compiled content slots only."
            ),
            "publication": (
                "A recurring producer must serialize updates with HMI retrieval or add "
                "a safe publication mechanism. The compiled setter can expose a new mode "
                "before its values and can expose mixed halves of a packed pair."
            ),
        },
        "interpretation_limits": [
            "No console transport or production reachability has been established.",
            (
                "The source table is writable runtime data initialized to zero; "
                "persistence across reboot has not been observed."
            ),
            (
                "The direct-literal inventory does not exclude computed addresses, "
                "aliases, or external writers."
            ),
            (
                "Input values are final HMI result encodings, not proven "
                "physical-unit inputs for every gauge."
            ),
            (
                "The extra internal G-force slot 19 is inferred to be "
                "longitudinal G from ordering and nearby diagnostics, not from "
                "a surviving enum-name string."
            ),
            (
                "GPS-clock placement at internal index 24 is an inference from "
                "the one-entry help shift and requires an independent consumer "
                "trace."
            ),
            "Static control flow does not prove successful runtime invocation or display behavior.",
        ],
        "safety": {
            "app_modified": False,
            "console_command_executed": False,
            "can_frame_transmitted": False,
            "configuration_modified": False,
            "storage_media_modified": False,
            "target_hardware_modified": False,
        },
    }

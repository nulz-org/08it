"""Contract verifiers for package metadata, APP release, program disc, and loading mode."""

from __future__ import annotations

from typing import Any

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
)

from .constants import (
    APP_PACKAGE_PATH,
    APP_RELEASE_CANDIDATE_NEWER,
    APP_RELEASE_EQUAL,
    APP_RELEASE_FILE_OFFSET,
    APP_RELEASE_INSTALLED_NEWER,
    APP_RELEASE_REQUIRED_STATUS,
    APP_RELEASE_SELECTOR,
    APP_RELEASE_TEXT_CAPACITY,
    BOOT_FAMILY_OFFSET,
    BOOT_FAMILY_SIZE,
    CANDIDATE_BOOT_FAMILY_BUFFER,
    DIRECTORY_CALLBACK_MINIMUM_BYTES,
    DIRECTORY_COND1_COPY_LIMIT,
    DIRECTORY_COND1_OFFSET,
    DIRECTORY_COND1_SOURCE_OFFSET,
    DIRECTORY_PATH_MAXIMUM_CHARACTERS,
    DIRECTORY_PATH_OFFSET,
    DIRECTORY_RECORD_CAPACITY,
    DIRECTORY_RECORD_SIZE,
    DIRECTORY_SCAN_FILE_OFFSET,
    DIRECTORY_SCAN_SIZE,
    DIRECTORY_SUM_OFFSET,
    DIRECTORY_SUM_SIZE,
    DIRECTORY_VER_TEXT_COPY_LIMIT,
    DIRECTORY_VER_TEXT_OFFSET,
    DIRECTORY_VER_TEXT_SOURCE_OFFSET,
    INSTALLED_BOOT_FAMILY_BUFFER,
    MAGIC_LOADING_MODE,
    NORMAL_LOADING_MODE,
    ZZATTRIB_FIRST_WORD_OFFSET,
    ZZATTRIB_FIRST_WORD_SIZE,
    ZZATTRIB_MINIMUM_BYTES,
    ZZATTRIB_OPAQUE_TAIL_OFFSET,
    ZZATTRIB_OPAQUE_TAIL_SIZE,
    ZZATTRIB_PATH,
    ZZATTRIB_SAFE_MARKER,
    ZZATTRIB_SORT_VALUES,
)
from .models_package import family_logical_path
from .models_state import (
    sys_load_event_index,
    zzattrib_candidate_order_action,
)
from .primitives import verify_literal
from .tables_package import (
    APP_RELEASE_LITERALS,
    LOADING_MODE_LITERALS,
    MAGIC_LOADING_LITERALS,
    PACKAGE_METADATA_LITERALS,
    PROGRAM_DISC_LITERALS,
)
from .tables_pld_sequences import MAGIC_LOADING_DIRECTORY_SELECTORS


def verify_package_metadata_contract(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    literals = [
        verify_literal(data, mapping, spec) for spec in PACKAGE_METADATA_LITERALS
    ]
    return {
        "zzattrib_reception": {
            "path": ZZATTRIB_PATH,
            "minimum_callback_payload_bytes": ZZATTRIB_MINIMUM_BYTES,
            "stored_field": {
                "storage_address": hex32(0x0A6825F0),
                "storage_width_bytes": 4,
                "primary_source": "unsigned little-endian 16-bit value at payload offset 0",
                "getter_address": hex32(0x082D1888),
                "setter_address": hex32(0x082D189C),
            },
            "primary_variant": {
                "state": 3,
                "state_name": "DSYS_LOAD_FNCSTS_FILE_READING",
                "handler_address": hex32(0x082D28EC),
                "event_index": sys_load_event_index(0x00A4, 0),
                "short_payload_error_state": 5,
                "stored_value": "unsigned little-endian 16-bit value at payload offset 0",
                "accepted_result": 1,
                "rejected_result": 2,
                "payload_bytes_read": [
                    {
                        "offset": ZZATTRIB_FIRST_WORD_OFFSET,
                        "size_bytes": ZZATTRIB_FIRST_WORD_SIZE,
                        "interpretation": "unsigned little-endian candidate-order field",
                    }
                ],
            },
            "secondary_variant": {
                "state": 20,
                "state_name": "DSYS_LOAD_FNCSTS_SAFE_FILE_READING",
                "handler_address": hex32(0x082D3E98),
                "event_index": sys_load_event_index(0x00A4, 0),
                "short_payload_error_state": 0x13,
                "stored_constant": "0x3030",
                "payload_field_used_for_stored_value": False,
                "selection": "SAFE recovery state table, not package content",
                "accepted_result": 1,
                "rejected_result": 2,
                "payload_bytes_read": [],
            },
            "first_word_behavior": {
                "field_offset": ZZATTRIB_FIRST_WORD_OFFSET,
                "field_size_bytes": ZZATTRIB_FIRST_WORD_SIZE,
                "sort_values": list(ZZATTRIB_SORT_VALUES),
                "sort_action": zzattrib_candidate_order_action(0, 1),
                "other_value_action": zzattrib_candidate_order_action(2, 1),
                "sort_key": "APP directory record ver_text",
                "sort_order": "descending unsigned bytewise order",
                "empty_table_action": zzattrib_candidate_order_action(0, 0),
                "safe_marker": {
                    "value": f"0x{ZZATTRIB_SAFE_MARKER:04x}",
                    "source": "state-20 callback constant, not package payload",
                },
            },
            "opaque_tail": {
                "offset": ZZATTRIB_OPAQUE_TAIL_OFFSET,
                "size_bytes": ZZATTRIB_OPAQUE_TAIL_SIZE,
                "read_by_primary_callback": False,
                "read_by_secondary_callback": False,
                "exact_acquired_value": "000000000000",
                "construction_policy": "preserve exact acquired zero bytes",
            },
            "post_scan_observation": (
                "After a nonempty primary APP directory scan, values 0 and 1 call the "
                "record sorter over ver_text in descending unsigned bytewise order. Other "
                "16-bit values preserve callback enumeration order."
            ),
            "boundary": (
                "The exact behavioral effect of the first word is recovered without assigning "
                "a vendor domain label. Bytes 2..7 are opaque package metadata: neither exact "
                "SYS_Load callback reads them, so a derived package must preserve the acquired "
                "zeros rather than invent semantics. The secondary value 0x3030 is a synthetic "
                "SAFE-route marker and is not read from ZZATTRIB.DAT."
            ),
        },
        "app_directory_index": {
            "path": APP_PACKAGE_PATH,
            "scan_handler_address": hex32(0x082D2808),
            "callback_buffer_minimum_bytes": DIRECTORY_CALLBACK_MINIMUM_BYTES,
            "file_window": {
                "file_offset": hex_offset(DIRECTORY_SCAN_FILE_OFFSET),
                "size_bytes": DIRECTORY_SCAN_SIZE,
                "last_file_offset_inclusive": hex_offset(
                    DIRECTORY_SCAN_FILE_OFFSET + DIRECTORY_SCAN_SIZE - 1
                ),
            },
            "table_base_address": hex32(0x0A682618),
            "capacity_records": DIRECTORY_RECORD_CAPACITY,
            "record_size_bytes": DIRECTORY_RECORD_SIZE,
            "fields": [
                {
                    "id": "fpass",
                    "record_offset": hex_offset(DIRECTORY_PATH_OFFSET),
                    "source": "callback path pointer",
                    "maximum_source_characters": DIRECTORY_PATH_MAXIMUM_CHARACTERS,
                },
                {
                    "id": "cond1",
                    "record_offset": hex_offset(DIRECTORY_COND1_OFFSET),
                    "callback_buffer_source_offset": hex_offset(
                        DIRECTORY_COND1_SOURCE_OFFSET
                    ),
                    "app_file_source_offset": hex_offset(
                        DIRECTORY_SCAN_FILE_OFFSET + DIRECTORY_COND1_SOURCE_OFFSET
                    ),
                    "copy_limit_bytes": DIRECTORY_COND1_COPY_LIMIT,
                    "resolved_value": "APP header family text",
                },
                {
                    "id": "ver_text",
                    "record_offset": hex_offset(DIRECTORY_VER_TEXT_OFFSET),
                    "callback_buffer_source_offset": hex_offset(
                        DIRECTORY_VER_TEXT_SOURCE_OFFSET
                    ),
                    "app_file_source_offset": hex_offset(
                        DIRECTORY_SCAN_FILE_OFFSET + DIRECTORY_VER_TEXT_SOURCE_OFFSET
                    ),
                    "copy_limit_bytes": DIRECTORY_VER_TEXT_COPY_LIMIT,
                    "resolved_value": "APP release text",
                },
                {
                    "id": "sum",
                    "record_offset": hex_offset(DIRECTORY_SUM_OFFSET),
                    "size_bytes": DIRECTORY_SUM_SIZE,
                    "source": "last four bytes of the APP file",
                    "file_read_offset": -4,
                },
            ],
            "operations": [
                "count records until the first empty path",
                "allocate the first empty record",
                "reject a path longer than 63 characters",
                "delete a record and compact later records",
                "sort records by ver_text in descending bytewise order",
            ],
            "boundary": (
                "The table is a projection of each APP file path, header family, release text, "
                "and trailing checksum word. These fields do not establish destination-family "
                "compatibility by themselves."
            ),
        },
        "verified_literals": literals,
    }


def verify_app_release_contract(
    data: bytes,
    mapping: AddressMap,
    strings: list[dict[str, Any]],
) -> dict[str, Any]:
    literals = [verify_literal(data, mapping, spec) for spec in APP_RELEASE_LITERALS]
    raw_release = data[
        APP_RELEASE_FILE_OFFSET : APP_RELEASE_FILE_OFFSET + APP_RELEASE_TEXT_CAPACITY
    ]
    try:
        installed_release = raw_release.split(b"\x00", 1)[0].decode("ascii")
    except UnicodeDecodeError as error:
        raise AppImageError("installed APP release text is not ASCII") from error
    if installed_release != "X2J92044":
        raise AppImageError(
            f"unexpected installed APP release at {hex_offset(APP_RELEASE_FILE_OFFSET)}"
        )
    return {
        "selector": f"0x{APP_RELEASE_SELECTOR:04x}",
        "required_sys_load_status": {
            "value": APP_RELEASE_REQUIRED_STATUS,
            "name": "DSYS_LOAD_FNCSTS_LOADING_START_WAIT",
        },
        "installed_release": {
            "value": installed_release,
            "app_file_offset": hex_offset(APP_RELEASE_FILE_OFFSET),
            "mapped_address": hex32(
                mapping.offset_to_address(APP_RELEASE_FILE_OFFSET, 1)
            ),
            "getter_address": hex32(0x082D1D0C),
        },
        "candidate_release": {
            "record_field": "ver_text",
            "record_offset": hex_offset(DIRECTORY_VER_TEXT_OFFSET),
            "app_file_offset": hex_offset(APP_RELEASE_FILE_OFFSET),
            "getter_address": hex32(0x082D1C0C),
        },
        "comparison": {
            "handler_address": hex32(0x082D1810),
            "maximum_bytes": APP_RELEASE_TEXT_CAPACITY,
            "ordering": "unsigned lexicographic byte order",
            "termination": "both bytes are NUL or 64 positions are consumed",
            "wildcard": {
                "byte": "0x2a",
                "character": "*",
                "scope": "either operand at the current position",
            },
            "raw_results": {
                "candidate_lower": -1,
                "equal_or_wildcard_equivalent": 0,
                "candidate_higher": 1,
            },
        },
        "release_decisions": {
            "candidate_newer": APP_RELEASE_CANDIDATE_NEWER,
            "installed_newer": APP_RELEASE_INSTALLED_NEWER,
            "equal_or_wildcard_equivalent": APP_RELEASE_EQUAL,
            "invalid": -1,
        },
        "record_ordering": {
            "sort_handler_address": hex32(0x082D1C94),
            "comparator_address": hex32(0x082D1866),
            "library_sort_address": hex32(0x09337460),
            "order": "ver_text descending",
            "exact_zzattrib_values_trigger_sort": [0, 1],
        },
        "hmi_consumers": [
            {
                "handler_address": hex32(address),
                "selector": f"0x{APP_RELEASE_SELECTOR:04x}",
                "acceptance_test": "result != -1",
                "branches_on_release_class": False,
            }
            for address in (0x090C2030, 0x090C217C, 0x090C23A0)
        ],
        "automated_same_or_higher_rejection": False,
        "diagnostic_strings": strings,
        "verified_literals": literals,
        "boundary": (
            "The executable classifies candidate-newer, installed-newer, and equal releases, "
            "but all three reviewed HMI consumers accept every non-error class. The documented "
            "same-or-higher skip remains an operator decision rather than an automatic loader gate. "
            "The comparison is meaningful only after the separate destination-family path gate."
        ),
    }


def verify_program_disc_contract(
    data: bytes,
    mapping: AddressMap,
    strings: list[dict[str, Any]],
) -> dict[str, Any]:
    literals = [verify_literal(data, mapping, spec) for spec in PROGRAM_DISC_LITERALS]
    return {
        "metadata_path": "/MMAIN001.DAT",
        "open_mode": 6,
        "compiled_readers": [
            {
                "id": "primary",
                "handler_address": hex32(0x08649D10),
                "read_size_bytes": 0x0195,
            },
            {
                "id": "secondary",
                "handler_address": hex32(0x0864A0C4),
                "read_size_bytes": 0x0380,
            },
        ],
        "field_decoder": {
            "handler_address": hex32(0x08453004),
            "byte_order": "two-byte characters with the low byte carrying ASCII",
            "selectors": [
                {"selector": 0, "id": "user", "offset": "0x000", "characters": 32},
                {"selector": 1, "id": "maker", "offset": "0x040", "characters": 32},
                {"selector": 2, "id": "system", "offset": "0x080", "characters": 16},
                {"selector": 3, "id": "format", "offset": "0x0a0", "characters": 32},
                {
                    "selector": 4,
                    "id": "data_version",
                    "offset": "0x0e0",
                    "characters": 32,
                },
                {"selector": 5, "id": "parts", "offset": "0x120", "characters": 32},
                {"selector": 6, "id": "disc_mode", "offset": "0x160", "bits": "13..15"},
                {
                    "selector": 7,
                    "id": "address_type",
                    "offset": "0x160",
                    "bits": "10..12",
                },
                {
                    "selector": 8,
                    "id": "disc_version",
                    "offset": "0x162",
                    "characters": 16,
                },
                {
                    "selector": 9,
                    "id": "raw_volume_data_address",
                    "offset": "0x180",
                    "bytes": 10,
                },
            ],
        },
        "acceptance_marker": {
            "field": "user",
            "required_value": "XANAVI",
            "validator_address": hex32(0x08453388),
            "comparison": "exact byte string equality",
        },
        "strings": strings,
        "verified_literals": literals,
        "boundary": (
            "This establishes recognition of the disc metadata prefix and its XANAVI user marker. "
            "It does not establish package-family compatibility or authorize an update."
        ),
    }


def verify_loading_mode_contract(
    data: bytes,
    mapping: AddressMap,
    strings_by_category: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    literals = [verify_literal(data, mapping, spec) for spec in LOADING_MODE_LITERALS]
    magic_literals = [
        verify_literal(data, mapping, spec) for spec in MAGIC_LOADING_LITERALS
    ]
    if [spec.selector for spec in MAGIC_LOADING_DIRECTORY_SELECTORS] != [
        0x50,
        0x0C,
        0x0D,
        0x0E,
    ]:
        raise AppImageError("cross-family directory selector order mismatch")
    staging_directory_strings = strings_by_category["staging_directory"]
    if {record["text"] for record in staging_directory_strings} != {
        "APP",
        "DSP",
        "XTP",
    }:
        raise AppImageError("cross-family staging directory string set mismatch")
    magic_directories = [
        {
            "selector": f"0x{spec.selector:02x}",
            "id": spec.identifier,
            "case_address": hex32(spec.case_address),
            "case_file_offset": hex_offset(
                mapping.address_to_offset(spec.case_address, 2)
            ),
            "path_template": "/{candidate_bot_family}"
            + "".join(f"/{segment}" for segment in spec.segments),
            "default_x2j_path": family_logical_path("X2J", spec.segments),
            "x2e_example_path": family_logical_path("X2E", spec.segments),
            "storage_selector": 1,
            "directory_create_result_checked": False,
        }
        for spec in MAGIC_LOADING_DIRECTORY_SELECTORS
    ]
    return {
        "handler_address": hex32(0x082DDF5C),
        "default_family": "X2J",
        "installed_family": {
            "size_bytes": BOOT_FAMILY_SIZE,
            "buffer_address": hex32(INSTALLED_BOOT_FAMILY_BUFFER),
            "primary_flash_address": hex32(0xA00110DC),
            "alternate_flash_address": hex32(0xA01810DC),
            "selection": (
                "The reviewed boot-layout branch selects one of two flash-bank addresses. "
                "Both addresses preserve offset 0x110dc within their respective BOT images."
            ),
        },
        "candidate_family": {
            "size_bytes": BOOT_FAMILY_SIZE,
            "buffer_address": hex32(CANDIDATE_BOOT_FAMILY_BUFFER),
            "boot_file_offset": hex_offset(BOOT_FAMILY_OFFSET),
            "reader_address": hex32(0x082DF178),
        },
        "comparison": {
            "function_address": hex32(0x093386C0),
            "width_bytes": BOOT_FAMILY_SIZE,
            "normal": {
                "condition": "installed family bytes equal candidate family bytes",
                "mode": NORMAL_LOADING_MODE,
            },
            "magic": {
                "condition": "installed family bytes differ from candidate family bytes",
                "mode": MAGIC_LOADING_MODE,
                "additional_action_address": hex32(0x082DBA04),
            },
        },
        "family_path_sources": {
            "consumer_address": hex32(0x082DCD78),
            "candidate": {
                "getter_address": hex32(0x082DE190),
                "buffer_address": hex32(CANDIDATE_BOOT_FAMILY_BUFFER),
                "width_bytes": BOOT_FAMILY_SIZE,
                "reviewed_selector_groups": [
                    "cross-family preparation",
                    "APP/DSP/XTP temporary files",
                    "BOT staging",
                    "SKIN staging and promotion",
                ],
            },
            "installed": {
                "getter_address": hex32(0x082DE180),
                "buffer_address": hex32(INSTALLED_BOOT_FAMILY_BUFFER),
                "width_bytes": BOOT_FAMILY_SIZE,
                "reviewed_selectors": ["0x20", "0x21", "0x22"],
                "reviewed_role": "SPLASH source selection",
            },
            "meaning": (
                "The shared builder selects the BOT family source per path selector. "
                "Candidate staging paths use the candidate family, while the reviewed "
                "SPLASH source selector uses the installed family."
            ),
        },
        "magic_preparation": {
            "region_id": "magic_loading_actions",
            "handler_address": hex32(0x082DBA04),
            "path_builder_address": hex32(0x082DCD78),
            "directory_creator_region_id": "staging_create_directory_wrapper",
            "directory_creator_address": hex32(0x082E13A0),
            "path_capacity_bytes": 0x100,
            "directories_in_call_order": magic_directories,
            "direct_operation_scope": (
                "build four candidate-family paths and request directory creation; "
                "no direct copy, rename, removal, payload write, or flash call"
            ),
            "result_handling": (
                "All four directory-creation return values are ignored and do not "
                "change the selected loading mode."
            ),
            "verified_literals": magic_literals,
            "verified_strings": staging_directory_strings,
        },
        "path_domain_separation": {
            "outer_package_gate": ZZATTRIB_PATH.rsplit("/", 1)[0],
            "family_relative_path_source": "candidate BOT family buffer",
            "cross_family_example": {
                "candidate_bot_family": "X2E",
                "prepared_directories": [
                    record["x2e_example_path"] for record in magic_directories
                ],
            },
            "meaning": (
                "Cross-family mode does not make /ZZPROG/X2E an alternate package-entry "
                "gate. Candidate staging paths use the family read from the candidate BOT, "
                "while selector 0x20 retains the installed family for SPLASH source lookup."
            ),
        },
        "persistent_record": {
            "writer_address": hex32(0x082DB350),
            "installed_family_selector": 1,
            "candidate_family_selector": 2,
            "field_width_bytes": BOOT_FAMILY_SIZE,
        },
        "verified_literals": literals,
        "boundary": (
            "The selector distinguishes same-family and cross-family BOT loading and the "
            "mode-2 preparation creates the candidate-family root plus APP, DSP, and XTP "
            "directories. It does not compare APP release numbers, bypass checksums, prove "
            "component compatibility, or make a foreign package directory directly selectable."
        ),
    }

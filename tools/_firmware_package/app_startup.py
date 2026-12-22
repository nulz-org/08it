"""APP marker discovery, startup flash-commit analysis, and APP header parser."""

from __future__ import annotations

import hashlib
import struct
from typing import Any

from tools._firmware_package.app_identity import app_family_path_inventory
from tools._firmware_package.constants import (
    APP_MARKERS,
    APP_RUNTIME_BASE,
    APP_STARTUP_FLASH_CALLER_BOOT_MODE_LITERAL_OFFSET,
    APP_STARTUP_FLASH_CALLER_HANDLER_LITERAL_OFFSET,
    APP_STARTUP_FLASH_HANDLER_PATH_LITERAL_OFFSET,
    APP_STARTUP_FLASH_HANDLER_PREDICATE_LITERAL_OFFSET,
    APP_STARTUP_FLASH_HANDLER_SCANNER_LITERAL_OFFSET,
    APP_STARTUP_FLASH_HANDLER_SPLASH_LITERAL_OFFSET,
    APP_STARTUP_FLASH_HANDLER_SPLASH_LOADER_LITERAL_OFFSET,
    APP_STARTUP_FLASH_HANDLER_SYSTEM_MODE_LITERAL_OFFSET,
    APP_STARTUP_FLASH_MAXIMUM_BOOT_PAYLOAD_BYTES,
    APP_STARTUP_FLASH_REGIONS,
    APP_STARTUP_FLASH_RUNTIME_BASE,
    APP_STARTUP_FLASH_SCANNER_MAXIMUM_LITERAL_OFFSET,
    APP_STARTUP_FLASH_SCANNER_PAYLOAD_LITERAL_OFFSET,
)
from tools._firmware_package.iso import FirmwarePackageError, read_ascii_at, read_u32_at
from tools.app_update_path import (
    APP_RELEASE_FILE_OFFSET,
    DIRECTORY_COND1_OFFSET,
    DIRECTORY_COND1_SOURCE_OFFSET,
    DIRECTORY_SCAN_FILE_OFFSET,
    DIRECTORY_SCAN_SIZE,
    DIRECTORY_SUM_OFFSET,
    DIRECTORY_VER_TEXT_OFFSET,
    DIRECTORY_VER_TEXT_SOURCE_OFFSET,
    trailing_checksum_observation,
)


def find_markers(data: bytes) -> dict[str, Any]:
    output: dict[str, Any] = {}
    for marker in APP_MARKERS:
        offset = data.find(marker.encode("ascii"))
        output[marker] = {
            "present": offset >= 0,
            "first_file_offset": f"0x{offset:08x}" if offset >= 0 else None,
        }
    return output


def find_byte_occurrences(data: bytes, value: bytes) -> list[int]:
    if not value:
        raise FirmwarePackageError("cannot search for an empty byte sequence")
    offsets = []
    cursor = 0
    while True:
        offset = data.find(value, cursor)
        if offset < 0:
            return offsets
        offsets.append(offset)
        cursor = offset + 1


def require_unique_occurrence(data: bytes, value: bytes, field: str) -> int:
    offsets = find_byte_occurrences(data, value)
    if len(offsets) != 1:
        raise FirmwarePackageError(
            f"{field} must occur exactly once, found {len(offsets)}"
        )
    return offsets[0]


def app_runtime_to_file_offset(data: bytes, address: int, field: str) -> int:
    offset = address - APP_STARTUP_FLASH_RUNTIME_BASE
    if offset < 0 or offset >= len(data):
        raise FirmwarePackageError(
            f"{field} runtime address is outside the APP mapping: 0x{address:08x}"
        )
    return offset


def verify_app_startup_flash_region(
    data: bytes,
    region_id: str,
    file_offset: int,
) -> dict[str, Any]:
    size_bytes, expected_sha256 = APP_STARTUP_FLASH_REGIONS[region_id]
    region = data[file_offset : file_offset + size_bytes]
    digest = hashlib.sha256(region).hexdigest()
    if len(region) != size_bytes or digest != expected_sha256:
        raise FirmwarePackageError(
            f"unexpected APP startup flash region {region_id}: {digest}"
        )
    return {
        "id": region_id,
        "file_offset": f"0x{file_offset:08x}",
        "runtime_address": f"0x{APP_STARTUP_FLASH_RUNTIME_BASE + file_offset:08x}",
        "size_bytes": size_bytes,
        "sha256": digest,
    }


def parse_app_startup_flash_commit(
    data: bytes,
    family: str,
) -> dict[str, Any] | None:
    boot_path = f"/dev1/{family}/BOT/"
    splash_path = f"/dev1/{family}/SKIN/SPLASH/"
    encoded_paths = {
        "boot": boot_path.encode("ascii") + b"\x00",
        "splash": splash_path.encode("ascii") + b"\x00",
    }
    path_occurrences = {
        role: find_byte_occurrences(data, value)
        for role, value in encoded_paths.items()
    }
    if not path_occurrences["boot"] and not path_occurrences["splash"]:
        return None
    if any(len(offsets) != 1 for offsets in path_occurrences.values()):
        raise FirmwarePackageError(
            "APP startup flash source paths must each occur exactly once"
        )

    path_offsets = {role: offsets[0] for role, offsets in path_occurrences.items()}
    path_runtime_addresses = {
        role: APP_STARTUP_FLASH_RUNTIME_BASE + offset
        for role, offset in path_offsets.items()
    }
    path_pointer_offsets = {
        role: require_unique_occurrence(
            data,
            struct.pack("<I", path_runtime_addresses[role]),
            f"APP startup flash {role} path pointer",
        )
        for role in ("boot", "splash")
    }

    handler_offset = (
        path_pointer_offsets["boot"] - APP_STARTUP_FLASH_HANDLER_PATH_LITERAL_OFFSET
    )
    handler_address = APP_STARTUP_FLASH_RUNTIME_BASE + handler_offset
    if (
        path_pointer_offsets["splash"]
        != handler_offset + APP_STARTUP_FLASH_HANDLER_SPLASH_LITERAL_OFFSET
    ):
        raise FirmwarePackageError(
            "APP startup flash path pointers do not share the reviewed handler layout"
        )
    handler_pointer_offset = require_unique_occurrence(
        data,
        struct.pack("<I", handler_address),
        "APP startup flash handler pointer",
    )
    caller_offset = (
        handler_pointer_offset - APP_STARTUP_FLASH_CALLER_HANDLER_LITERAL_OFFSET
    )
    if (
        read_u32_at(
            data,
            caller_offset + APP_STARTUP_FLASH_CALLER_HANDLER_LITERAL_OFFSET,
            "APP startup flash caller handler literal",
        )
        != handler_address
    ):
        raise FirmwarePackageError(
            "APP startup flash caller does not target its handler"
        )

    scanner_address = read_u32_at(
        data,
        handler_offset + APP_STARTUP_FLASH_HANDLER_SCANNER_LITERAL_OFFSET,
        "APP startup flash directory scanner literal",
    )
    scanner_offset = app_runtime_to_file_offset(
        data,
        scanner_address,
        "APP startup flash directory scanner",
    )
    splash_loader_address = read_u32_at(
        data,
        handler_offset + APP_STARTUP_FLASH_HANDLER_SPLASH_LOADER_LITERAL_OFFSET,
        "APP startup flash splash loader literal",
    )
    splash_loader_offset = app_runtime_to_file_offset(
        data,
        splash_loader_address,
        "APP startup flash splash loader",
    )
    payload_loader_address = read_u32_at(
        data,
        scanner_offset + APP_STARTUP_FLASH_SCANNER_PAYLOAD_LITERAL_OFFSET,
        "APP startup flash payload loader literal",
    )
    payload_loader_offset = app_runtime_to_file_offset(
        data,
        payload_loader_address,
        "APP startup flash payload loader",
    )
    maximum_payload = read_u32_at(
        data,
        scanner_offset + APP_STARTUP_FLASH_SCANNER_MAXIMUM_LITERAL_OFFSET,
        "APP startup flash maximum payload literal",
    )
    if maximum_payload != APP_STARTUP_FLASH_MAXIMUM_BOOT_PAYLOAD_BYTES:
        raise FirmwarePackageError(
            f"unexpected APP startup flash maximum payload: 0x{maximum_payload:08x}"
        )

    region_offsets = {
        "early_boot_stage_dispatch": caller_offset,
        "boot_payload_hdd_to_flash": payload_loader_offset,
        "boot_staging_directory_scan": scanner_offset,
        "boot_stage_splash_loader": splash_loader_offset,
        "usb_named_boot_stage": handler_offset,
    }
    reviewed_regions = [
        verify_app_startup_flash_region(data, region_id, region_offsets[region_id])
        for region_id in APP_STARTUP_FLASH_REGIONS
    ]

    loader_name_offset = require_unique_occurrence(
        data,
        b"PUD_PromUSBLoader",
        "APP startup flash loader name",
    )
    boot_mode_getter = read_u32_at(
        data,
        caller_offset + APP_STARTUP_FLASH_CALLER_BOOT_MODE_LITERAL_OFFSET,
        "APP startup flash boot-mode getter literal",
    )
    system_mode_getter = read_u32_at(
        data,
        handler_offset + APP_STARTUP_FLASH_HANDLER_SYSTEM_MODE_LITERAL_OFFSET,
        "APP startup flash system-mode getter literal",
    )
    runtime_predicate = read_u32_at(
        data,
        handler_offset + APP_STARTUP_FLASH_HANDLER_PREDICATE_LITERAL_OFFSET,
        "APP startup flash runtime predicate literal",
    )
    verified_literals = [
        {
            "id": "boot_mode_getter",
            "file_offset": (
                f"0x{caller_offset + APP_STARTUP_FLASH_CALLER_BOOT_MODE_LITERAL_OFFSET:08x}"
            ),
            "value": f"0x{boot_mode_getter:08x}",
        },
        {
            "id": "stage_handler",
            "file_offset": f"0x{handler_pointer_offset:08x}",
            "value": f"0x{handler_address:08x}",
        },
        {
            "id": "system_execution_mode_getter",
            "file_offset": (
                f"0x{handler_offset + APP_STARTUP_FLASH_HANDLER_SYSTEM_MODE_LITERAL_OFFSET:08x}"
            ),
            "value": f"0x{system_mode_getter:08x}",
        },
        {
            "id": "runtime_predicate",
            "file_offset": (
                f"0x{handler_offset + APP_STARTUP_FLASH_HANDLER_PREDICATE_LITERAL_OFFSET:08x}"
            ),
            "value": f"0x{runtime_predicate:08x}",
        },
        {
            "id": "directory_scanner",
            "file_offset": (
                f"0x{handler_offset + APP_STARTUP_FLASH_HANDLER_SCANNER_LITERAL_OFFSET:08x}"
            ),
            "value": f"0x{scanner_address:08x}",
        },
        {
            "id": "boot_source_path",
            "file_offset": f"0x{path_pointer_offsets['boot']:08x}",
            "value": f"0x{path_runtime_addresses['boot']:08x}",
        },
        {
            "id": "splash_source_path",
            "file_offset": f"0x{path_pointer_offsets['splash']:08x}",
            "value": f"0x{path_runtime_addresses['splash']:08x}",
        },
        {
            "id": "splash_loader",
            "file_offset": (
                f"0x{handler_offset + APP_STARTUP_FLASH_HANDLER_SPLASH_LOADER_LITERAL_OFFSET:08x}"
            ),
            "value": f"0x{splash_loader_address:08x}",
        },
        {
            "id": "maximum_boot_payload_bytes",
            "file_offset": (
                f"0x{scanner_offset + APP_STARTUP_FLASH_SCANNER_MAXIMUM_LITERAL_OFFSET:08x}"
            ),
            "value": f"0x{maximum_payload:08x}",
        },
        {
            "id": "payload_loader",
            "file_offset": (
                f"0x{scanner_offset + APP_STARTUP_FLASH_SCANNER_PAYLOAD_LITERAL_OFFSET:08x}"
            ),
            "value": f"0x{payload_loader_address:08x}",
        },
    ]
    return {
        "compiled_loader_name": "PUD_PromUSBLoader",
        "loader_name_file_offset": f"0x{loader_name_offset:08x}",
        "reviewed_regions": reviewed_regions,
        "verified_literals": verified_literals,
        "entry_conditions": [
            {
                "id": "boot_mode",
                "getter_address": f"0x{boot_mode_getter:08x}",
                "required_value": 1,
            },
            {
                "id": "system_execution_mode",
                "getter_address": f"0x{system_mode_getter:08x}",
                "required_value": 2,
            },
            {
                "id": "runtime_predicate",
                "handler_address": f"0x{runtime_predicate:08x}",
                "required_value": 1,
                "domain_meaning": "unresolved",
            },
        ],
        "source_paths": [
            {
                "role": role,
                "path": boot_path if role == "boot" else splash_path,
                "file_offset": f"0x{path_offsets[role]:08x}",
                "runtime_address": f"0x{path_runtime_addresses[role]:08x}",
                "pointer_file_offset": f"0x{path_pointer_offsets[role]:08x}",
            }
            for role in ("boot", "splash")
        ],
        "call_chain": {
            "early_dispatch_address": f"0x{APP_RUNTIME_BASE + caller_offset:08x}",
            "handler_address": f"0x{handler_address:08x}",
            "directory_scanner_address": f"0x{scanner_address:08x}",
            "payload_loader_address": f"0x{payload_loader_address:08x}",
            "splash_loader_address": f"0x{splash_loader_address:08x}",
        },
        "maximum_boot_payload_bytes": maximum_payload,
        "destination": "persistent FLASH",
        "code_identity": {
            "region_count": len(reviewed_regions),
            "regions": [
                {
                    "id": region["id"],
                    "size_bytes": region["size_bytes"],
                    "sha256": region["sha256"],
                }
                for region in reviewed_regions
            ],
        },
        "direct_observation": (
            "The early dispatcher requires boot mode 1. The stage handler additionally "
            "requires system execution mode 2 and a runtime predicate equal to 1, scans "
            "the family-bound BOT staging directory, then passes that result and the "
            "family-bound SKIN/SPLASH directory to the splash loader. The scanner calls "
            "the HDD-to-FLASH payload loader with a 0x400000-byte maximum."
        ),
        "scope_boundary": (
            "This proves a family-bound startup consumer for staged BOT and SPLASH data. "
            "It does not prove that a particular restart establishes every entry "
            "condition, and it does not load or execute APP.BIN."
        ),
    }


def parse_app(
    data: bytes,
    family: str | None = None,
    filename: str | None = None,
) -> dict[str, Any]:
    if len(data) < 0x400 or len(data) % 4:
        raise FirmwarePackageError("APP input is too short or not word-aligned")
    version_a = read_ascii_at(data, 0x0DC, 16, "APP version A")
    sequence = read_ascii_at(data, 0x0FC, 4, "APP sequence")
    header_family = read_ascii_at(data, 0x110, 16, "APP family")
    build_id = read_ascii_at(data, 0x120, 16, "APP build id")
    version_b = read_ascii_at(data, APP_RELEASE_FILE_OFFSET, 16, "APP version B")
    build_date = read_ascii_at(data, 0x1A0, 16, "APP build date")
    language_pattern = read_ascii_at(data, 0x340, 8, "APP language pattern")
    if version_a != version_b:
        raise FirmwarePackageError("APP header version copies differ")
    if family is not None and header_family != family:
        raise FirmwarePackageError(
            f"APP family mismatch: directory {family}, header {header_family}"
        )
    if not sequence.isdigit() or len(sequence) != 4:
        raise FirmwarePackageError("APP sequence is not four decimal digits")
    if filename is not None and filename != f"APP{sequence}":
        raise FirmwarePackageError(
            f"APP filename {filename} does not match header sequence {sequence}"
        )
    checksum = trailing_checksum_observation(data)
    if not checksum["valid_as_complete_descriptor_region"]:
        raise FirmwarePackageError(f"APP trailing checksum is invalid for {version_a}")
    report: dict[str, Any] = {
        "family": header_family,
        "version": version_a,
        "sequence": sequence,
        "build_id": build_id,
        "build_date": build_date,
        "language_pattern": language_pattern,
        "trailing_checksum": checksum,
        "loader_directory_record": {
            "scan_file_offset": f"0x{DIRECTORY_SCAN_FILE_OFFSET:08x}",
            "scan_size_bytes": DIRECTORY_SCAN_SIZE,
            "cond1": {
                "record_offset": f"0x{DIRECTORY_COND1_OFFSET:02x}",
                "callback_offset": f"0x{DIRECTORY_COND1_SOURCE_OFFSET:02x}",
                "app_file_offset": (
                    f"0x{DIRECTORY_SCAN_FILE_OFFSET + DIRECTORY_COND1_SOURCE_OFFSET:08x}"
                ),
                "value": header_family,
            },
            "ver_text": {
                "record_offset": f"0x{DIRECTORY_VER_TEXT_OFFSET:02x}",
                "callback_offset": f"0x{DIRECTORY_VER_TEXT_SOURCE_OFFSET:02x}",
                "app_file_offset": (
                    f"0x{DIRECTORY_SCAN_FILE_OFFSET + DIRECTORY_VER_TEXT_SOURCE_OFFSET:08x}"
                ),
                "value": version_b,
            },
            "sum": {
                "record_offset": f"0x{DIRECTORY_SUM_OFFSET:02x}",
                "file_read_offset": -4,
                "value": checksum["stored_trailing_word"],
            },
        },
        "markers": find_markers(data),
        "family_bound_paths": app_family_path_inventory(data, header_family),
    }
    startup_flash_commit = parse_app_startup_flash_commit(data, header_family)
    if startup_flash_commit is not None:
        report["startup_flash_commit"] = startup_flash_commit
    return report

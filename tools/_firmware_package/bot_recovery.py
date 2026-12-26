"""BOT application recovery, restart handoff, and top-level BOT parser."""

from __future__ import annotations

import hashlib
from typing import Any

from tools._firmware_package.bot_boot_mode import parse_bot_boot_mode
from tools._firmware_package.bot_cold_boot_usb import (
    EU_BOT_USB_PATH_TABLE_CANDIDATES,
    parse_bot_cold_boot_usb,
)
from tools._firmware_package.bot_constants import (
    BOT_APPLICATION_PATH_TABLE_LITERALS,
    BOT_APPLICATION_RECOVERY_HASHES,
    BOT_APPLICATION_RECOVERY_LITERALS,
    BOT_APPLICATION_RECOVERY_REGIONS,
    BOT_BOOT_MODE_COMMAND_TABLE_SLOTS,
    BOT_BOOT_MODE_LITERALS,
    BOT_BOOT_MODE_REGIONS,
    BOT_RESTART_HANDOFF_HASHES,
    BOT_RESTART_HANDOFF_LITERALS,
    BOT_RESTART_HANDOFF_REGIONS,
    BOT_STARTUP_PREDICATE_LITERALS,
    BOT_STARTUP_PREDICATE_REGIONS,
)
from tools._firmware_package.bot_predicate import parse_bot_startup_predicate
from tools._firmware_package.iso import (
    FirmwarePackageError,
    read_ascii_at,
    read_c_string_at,
    read_u32_at,
)
from tools.app_update_path import BOOT_FAMILY_OFFSET, BOOT_FAMILY_SIZE


def parse_bot_application_recovery(data: bytes, family: str) -> dict[str, Any]:
    minimum_size = max(
        offset + size for _name, offset, size in BOT_APPLICATION_RECOVERY_REGIONS
    )
    if len(data) < minimum_size:
        raise FirmwarePackageError(
            "BOT input does not contain the application recovery code"
        )

    reviewed_regions = []
    for name, offset, size in BOT_APPLICATION_RECOVERY_REGIONS:
        digest = hashlib.sha256(data[offset : offset + size]).hexdigest()
        expected = BOT_APPLICATION_RECOVERY_HASHES[name]
        if digest != expected:
            raise FirmwarePackageError(
                f"unexpected BOT application recovery region {name}: {digest}"
            )
        reviewed_regions.append(
            {
                "id": name,
                "file_offset": f"0x{offset:08x}",
                "runtime_address": f"0x{offset:08x}",
                "size_bytes": size,
                "sha256": digest,
            }
        )

    verified_literals = []
    for offset, expected in BOT_APPLICATION_RECOVERY_LITERALS.items():
        actual = read_u32_at(data, offset, f"BOT recovery literal at 0x{offset:08x}")
        if actual != expected:
            raise FirmwarePackageError(
                f"unexpected BOT recovery literal at 0x{offset:08x}: 0x{actual:08x}"
            )
        verified_literals.append(
            {
                "file_offset": f"0x{offset:08x}",
                "value": f"0x{actual:08x}",
            }
        )

    path_table_addresses = [
        read_u32_at(data, offset, f"BOT path-table literal at 0x{offset:08x}")
        for offset in BOT_APPLICATION_PATH_TABLE_LITERALS
    ]
    if len(set(path_table_addresses)) != 1:
        raise FirmwarePackageError("BOT selection and normalization path tables differ")
    path_table_address = path_table_addresses[0]
    path_pointers = [
        read_u32_at(
            data,
            path_table_address + index * 4,
            f"BOT recovery path pointer {index}",
        )
        for index in range(6)
    ]
    paths = [
        read_c_string_at(data, pointer, f"BOT recovery path {index}")
        for index, pointer in enumerate(path_pointers)
    ]
    expected_paths = [
        f"/dev1/{family}/APP/APP.BIN",
        f"/dev1/{family}/APP/APP.TMP",
        f"/dev1/{family}/APP/APP.BAK",
        f"/dev1/{family}/XTP/XTP.BIN",
        f"/dev1/{family}/XTP/XTP.TMP",
        f"/dev1/{family}/XTP/XTP.BAK",
    ]
    if paths != expected_paths:
        raise FirmwarePackageError(
            f"unexpected BOT application recovery path table for {family}: {paths}"
        )

    for literal_offset, value in zip(
        BOT_APPLICATION_PATH_TABLE_LITERALS,
        path_table_addresses,
        strict=True,
    ):
        verified_literals.append(
            {
                "file_offset": f"0x{literal_offset:08x}",
                "value": f"0x{value:08x}",
                "meaning": "application and XTP path-table address",
            }
        )

    return {
        "address_model": (
            "The reviewed first flash bank is mapped at zero, so its runtime addresses "
            "equal BOT file offsets."
        ),
        "reviewed_regions": reviewed_regions,
        "verified_literals": verified_literals,
        "path_table": {
            "address": f"0x{path_table_address:08x}",
            "records": [
                {
                    "index": index,
                    "pointer": f"0x{pointer:08x}",
                    "path": path,
                }
                for index, (pointer, path) in enumerate(
                    zip(path_pointers, paths, strict=True)
                )
            ],
        },
        "component_selector": {
            "handler_address": "0x00030ec0",
            "result": 0,
            "record_offset_bytes": 0,
            "selected_component": "APP",
            "dormant_record_offset_bytes": 12,
            "dormant_component": "XTP",
        },
        "selection": {
            "entry_address": "0x0003279c",
            "handler_address": "0x000323f0",
            "probe_address": "0x00032144",
            "priority": ["APP.BIN", "APP.TMP", "APP.BAK"],
            "state_by_selected_file": {
                "APP.BIN": 0,
                "APP.TMP": 1,
                "APP.BAK": 2,
            },
            "failure": "all three candidates rejected",
        },
        "post_load_normalization": {
            "entry_address": "0x0003292c",
            "dispatcher_address": "0x00032558",
            "loaded_image_address": "0x08002000",
            "selected_bin": {
                "state": 0,
                "handler_address": "0x000321a4",
                "result": "APP.BIN and APP.BAK both contain the loaded APP; APP.TMP is absent",
            },
            "selected_tmp": {
                "state": 1,
                "handler_address": "0x0003232c",
                "result": "APP.BIN and APP.BAK both contain the loaded APP; APP.TMP is absent",
            },
            "selected_bak": {
                "state": 2,
                "handler_address": "0x000322a4",
                "result": "APP.BIN and APP.BAK both contain the loaded APP; APP.TMP is absent",
            },
            "transactional_write": {
                "handler_address": "0x00031f9c",
                "source_address": "0x08002000",
                "sequence": [
                    "write loaded APP to temporary",
                    "rename temporary to destination",
                ],
            },
        },
        "scope_boundary": (
            "The acquired BOT selector uses the APP record. The adjacent XTP record is not "
            "selected by the reviewed constant-zero component selector, and this code does "
            "not establish DSP recovery."
        ),
    }


def parse_bot_restart_handoff(data: bytes) -> dict[str, Any]:
    region_end = max(
        offset + size for _name, offset, size in BOT_RESTART_HANDOFF_REGIONS
    )
    literal_end = max(BOT_RESTART_HANDOFF_LITERALS) + 4
    if len(data) < max(region_end, literal_end):
        raise FirmwarePackageError(
            "BOT input does not contain the restart handoff code"
        )

    reviewed_regions = []
    for name, offset, size in BOT_RESTART_HANDOFF_REGIONS:
        digest = hashlib.sha256(data[offset : offset + size]).hexdigest()
        expected = BOT_RESTART_HANDOFF_HASHES[name]
        if digest != expected:
            raise FirmwarePackageError(
                f"unexpected BOT restart handoff region {name}: {digest}"
            )
        reviewed_regions.append(
            {
                "id": name,
                "file_offset": f"0x{offset:08x}",
                "runtime_address": f"0x{offset:08x}",
                "size_bytes": size,
                "sha256": digest,
            }
        )

    verified_literals = []
    for offset, expected in BOT_RESTART_HANDOFF_LITERALS.items():
        actual = read_u32_at(data, offset, f"BOT restart literal at 0x{offset:08x}")
        if actual != expected:
            raise FirmwarePackageError(
                f"unexpected BOT restart literal at 0x{offset:08x}: 0x{actual:08x}"
            )
        verified_literals.append(
            {
                "file_offset": f"0x{offset:08x}",
                "value": f"0x{actual:08x}",
            }
        )

    mode_state_address = read_u32_at(
        data,
        0x0001DAA0,
        "BOT version-local loading-mode state address",
    )
    if mode_state_address not in (0x13C5C650, 0x13C5C670):
        raise FirmwarePackageError(
            f"unexpected BOT loading-mode state address: 0x{mode_state_address:08x}"
        )
    reset_diagnostic_addresses = tuple(
        read_u32_at(data, offset, f"BOT reset diagnostic address at 0x{offset:08x}")
        for offset in (0x00026634, 0x0002663C, 0x00026640)
    )
    allowed_reset_diagnostic_addresses = (
        (0x00114AE0, 0x00114B08, 0x00114B3C),
        (0x00114BE0, 0x00114C08, 0x00114C3C),
    )
    if reset_diagnostic_addresses not in allowed_reset_diagnostic_addresses:
        raise FirmwarePackageError(
            "unexpected BOT reset diagnostic literal pool: "
            f"{tuple(f'0x{value:08x}' for value in reset_diagnostic_addresses)}"
        )

    return {
        "address_model": (
            "The reviewed first flash bank is mapped at zero, so its runtime addresses "
            "equal BOT file offsets."
        ),
        "reviewed_regions": reviewed_regions,
        "verified_literals": verified_literals,
        "version_local_addresses": {
            "loading_mode_state": f"0x{mode_state_address:08x}",
            "reset_diagnostics": [
                f"0x{value:08x}" for value in reset_diagnostic_addresses
            ],
            "effect": (
                "The two disc revisions relocate state and diagnostic data without changing "
                "the reviewed marker consumer, reset-wrapper code, or reset primitive."
            ),
        },
        "loading_mode_marker": {
            "consumer_address": "0x0001da28",
            "address": "0xb5ffff84",
            "word_little_endian": "0x544f4f42",
            "ascii": "BOOT",
            "baseline_mode_1_match": 4,
            "baseline_mode_4_secondary_results": [8, 16],
            "cleared_after_read": True,
        },
        "reset": {
            "restart_vector": {
                "file_offset": "0x00000030",
                "runtime_address": "0x00000030",
                "size_bytes": 0x94,
                "status_register_value": "0x400000f0",
                "fixed_vector_offset": "0x00000030",
                "conditional_marker": {
                    "address": "0xa0181000",
                    "value": "0x434d504c",
                    "matched_target": "0xa0180030",
                },
                "unconditional_target": "0xa0010030",
                "interpretation": (
                    "The entry initializes low-level state and transfers the same 0x30 "
                    "vector offset into the conditional A018 image and then the A001 image."
                ),
            },
            "internal_reset_path": {
                "wrapper_address": "0x000265f4",
                "wrapper_rule": "arguments 0 and 1 call the reset primitive",
                "primitive_address": "0x00032b98",
                "terminal_vector": "0xa0000000",
                "observed_wrapper_callers": [
                    {"address": "0x000279cc", "argument": 0},
                    {"address": "0x000269e8", "argument": 1},
                ],
            },
        },
        "scope_boundary": (
            "The BOT contains a restart vector at offset 0x30, the BOOT-marker consumer, "
            "and a separate internal reset primitive at 0x32b98. The owned APP transfer "
            "targets the restart vector rather than the internal primitive. No X2J BOT "
            "image is available."
        ),
    }


def parse_bot(data: bytes, family: str, filename: str) -> dict[str, Any]:
    if len(data) < 0x11104:
        raise FirmwarePackageError("BOT input is too short")
    source_id = read_ascii_at(data, 0x11090, 12, "BOT source id")
    source_path = read_ascii_at(data, 0x1109C, 40, "BOT source path")
    build_timestamp = read_ascii_at(data, 0x110C4, 20, "BOT build timestamp")
    version = read_ascii_at(data, BOOT_FAMILY_OFFSET, 16, "BOT version")
    loader_family = read_ascii_at(
        data,
        BOOT_FAMILY_OFFSET,
        BOOT_FAMILY_SIZE,
        "BOT loader family",
    )
    sequence = read_ascii_at(data, 0x11100, 4, "BOT sequence")
    if filename != f"BOT{sequence}":
        raise FirmwarePackageError(
            f"BOT filename {filename} does not match header sequence {sequence}"
        )
    if not version.startswith(family):
        raise FirmwarePackageError(
            f"BOT version {version} does not match directory family {family}"
        )
    if loader_family != family:
        raise FirmwarePackageError(
            f"BOT loader family {loader_family} does not match directory family {family}"
        )
    report: dict[str, Any] = {
        "source_id": source_id,
        "source_path": source_path,
        "build_timestamp": build_timestamp,
        "version": version,
        "sequence": sequence,
        "loading_mode_family_probe": {
            "file_offset": f"0x{BOOT_FAMILY_OFFSET:08x}",
            "size_bytes": BOOT_FAMILY_SIZE,
            "value": loader_family,
        },
    }
    recovery_minimum = max(
        offset + size for _name, offset, size in BOT_APPLICATION_RECOVERY_REGIONS
    )
    if len(data) >= recovery_minimum:
        report["early_application_recovery"] = parse_bot_application_recovery(
            data, family
        )
    restart_region_end = max(
        offset + size for _name, offset, size in BOT_RESTART_HANDOFF_REGIONS
    )
    restart_literal_end = max(BOT_RESTART_HANDOFF_LITERALS) + 4
    if len(data) >= max(restart_region_end, restart_literal_end):
        report["restart_handoff"] = parse_bot_restart_handoff(data)
    predicate_region_end = max(
        offset + size for _name, offset, size in BOT_STARTUP_PREDICATE_REGIONS
    )
    predicate_literal_end = max(BOT_STARTUP_PREDICATE_LITERALS) + 4
    if len(data) >= max(predicate_region_end, predicate_literal_end):
        report["startup_predicate"] = parse_bot_startup_predicate(data, family)
    boot_mode_region_end = max(
        offset + size for _name, offset, size in BOT_BOOT_MODE_REGIONS
    )
    boot_mode_literal_end = max(BOT_BOOT_MODE_LITERALS) + 4
    boot_mode_slot_end = max(BOT_BOOT_MODE_COMMAND_TABLE_SLOTS) + 8
    if len(data) >= max(
        boot_mode_region_end, boot_mode_literal_end, boot_mode_slot_end
    ):
        report["boot_mode"] = parse_bot_boot_mode(data, family)
    cold_boot_min = max(EU_BOT_USB_PATH_TABLE_CANDIDATES) + 32
    if len(data) >= cold_boot_min:
        report["cold_boot_usb_loader"] = parse_bot_cold_boot_usb(data, family)
    return report

"""BOT cold-boot USB-to-HDD loader verification for EU controls and owned X2J90012."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any
import zlib

from tools._firmware_package.bot_constants import (
    BOT_APPLICATION_RECOVERY_HASHES,
    BOT_APPLICATION_RECOVERY_REGIONS,
    BOT_BOOT_MODE_HASHES,
    BOT_BOOT_MODE_REGIONS,
    BOT_RESTART_HANDOFF_HASHES,
    BOT_RESTART_HANDOFF_REGIONS,
    BOT_STARTUP_PREDICATE_HASHES,
    BOT_STARTUP_PREDICATE_REGIONS,
    SH4_COMPARE_IMMEDIATE_R0_BASE,
    SH4_MOVE_IMMEDIATE_R4_BASE,
)
from tools._firmware_package.iso import (
    FirmwarePackageError,
    IsoAnalysis,
    read_ascii_at,
    read_c_string_at,
    read_u16_at,
    read_u32_at,
)

if TYPE_CHECKING:
    from pathlib import Path

BOT_COLD_BOOT_USB_COMPONENTS = (
    "APP",
    "DSP",
    "LANG",
    "XTP",
    "BOT",
    "ECU_UP",
    "SKIN",
    "CNFTBL",
)

# Fixed cold-boot USB regions: id, EU offset, size, X2J delta, SHA-256.
BOT_COLD_BOOT_USB_FIXED_REGIONS: tuple[tuple[str, int, int, int, str], ...] = (
    (
        "usb_boot_dispatch_outer",
        0x00026E6C,
        98,
        -0x590,
        "34de739125d6bfcdc6e8ae2995f1e0fbf89e5a79f5fc1253f8680a03e22a79bb",
    ),
    (
        "usb_boot_dispatch",
        0x00026DB8,
        128,
        -0x590,
        "448b3f670210e6206988dba617e2580f291e6d07a161a14c3bd38c4e9dd1c8c1",
    ),
    (
        "foreign_family_cleanup",
        0x00030ECC,
        364,
        -0x3BC,
        "9ba6cacf52034edbae56df1606b743294b75328e48a56eeaba28f6e87a07d5e6",
    ),
    (
        "usb_read_file_bounded",
        0x00031194,
        290,
        -0x3BC,
        "7c4e93615fcc1093d9ad4745d50919dea2c8f1deb486e329c14ce24179c8c5f9",
    ),
    (
        "usb_first_regular_file",
        0x00031360,
        234,
        -0x3BC,
        "6120507a03f054c6744229e8e216f27c19d5f4e0d15446d921920bd4c60b47ed",
    ),
    (
        "usb_dir_has_entries",
        0x0003148C,
        280,
        -0x3BC,
        "5d2c094be13a777f481321355cbe4c5ad85edd6ca3d63a36e4d2fb03a155201e",
    ),
    (
        "usb_dir_scanner",
        0x000315EC,
        422,
        -0x3BC,
        "bb61ced4d44622579027195cfa8b3caaa9a74c09889409c0a92762171f8525a6",
    ),
    (
        "usb_binary_installer",
        0x000317D0,
        314,
        -0x3BC,
        "1e2a385bf4e890b8cc55e2823a85ad18595bc5d9927fe29cad202bef79ecea73",
    ),
    (
        "usb_app_loader_wrapper",
        0x0003195C,
        20,
        -0x3BC,
        "683010781e9a66b4f663fc94333aa0539794996faaabdbb9a1b560a175164f97",
    ),
    (
        "usb_component_loader",
        0x00031BC4,
        518,
        -0x3BC,
        "35d31c446ed0f8dd95335c29c54bec070f75915e8510d1eae4640491ebb47d57",
    ),
    (
        "usb_halt_loop",
        0x00031E4C,
        56,
        -0x3BC,
        "9584d48e591325bdd15994566b01e493ae84387ecc6223b3ca107aac82315f3c",
    ),
    (
        "usb_loading_orchestrator",
        0x00031E98,
        166,
        -0x3BC,
        "7c8330cc4ed1c3159f83a60fbc4349fdd5eaab70c2c59fd6689118e36382f5d6",
    ),
    (
        "usb_normal_mode_entry",
        0x000329CC,
        84,
        -0x3BC,
        "aed528d5caf02868998cb2fd6eb45cf4ad64af113ec88eb3a79b9e7757fbd33a",
    ),
)

BOT_USB2_MGR_ENTRY_SIZE = 180
BOT_USB2_MGR_ENTRY_SHA256 = (
    "d5e8c49a2ff52bfe174ac822ab3463a90cce7deea6f2aaf8d3fddbbec9306a21"
)
BOT_USB_READY_CHECK_SIZE = 68
BOT_USB_READY_CHECK_SHA256 = (
    "1fb4101442cb76faeb3605e8478f3e3072d2aaa3144853cc6ba037969a1e3a79"
)
BOT_USB2_MGR_TO_READY_DELTA = 0xDC

BOT_USB_APP_LOAD_BASE = 0x08002000
BOT_USB_APP_SIZE_LIMIT = 0x03FFE000
BOT_USB_APP_EAC_START = 0x08002004
BOT_USB_HALT_OK_MASK = 0x5555
BOT_USB_HALT_ERR_MASK = 0xAAAA
BOT_USB_HALT_PERIOD_MS = 1000
BOT_USB_HALT_LED_MASK = 0xFFFF

EU_BOT_USB_PATH_TABLE_CANDIDATES = (0x00145E40, 0x00145D40)
X2J_BOT_USB_PATH_TABLE_ADDRESS = 0x00147054
X2J_BOT_BANK0_SIZE = 0x00180000
X2J_BOT_SECTOR0_CRC32 = 0xC46FDF90
X2J_BOT_VERSION = "X2J90012"
X2J_BOT_CMPL_MAGIC = 0x434D504C


def _verify_path_table_at(
    data: bytes,
    table_address: int,
    family: str,
) -> list[dict[str, Any]]:
    expected = [f"/x/{family}/{comp}/" for comp in BOT_COLD_BOOT_USB_COMPONENTS]
    records: list[dict[str, Any]] = []
    for index, expected_path in enumerate(expected):
        pointer = read_u32_at(
            data, table_address + index * 4, f"BOT USB path table[{index}]"
        )
        if not (0 < pointer < len(data)):
            raise FirmwarePackageError(
                f"BOT USB path table pointer out of bounds at 0x{table_address + index * 4:08x}: 0x{pointer:08x}"
            )
        actual = read_c_string_at(data, pointer, f"BOT USB path[{index}]")
        if actual != expected_path:
            raise FirmwarePackageError(
                f"unexpected BOT USB path[{index}] at 0x{table_address:08x}: "
                f"{actual!r} != {expected_path!r}"
            )
        records.append(
            {
                "index": index,
                "component": BOT_COLD_BOOT_USB_COMPONENTS[index],
                "pointer": f"0x{pointer:08x}",
                "path": actual,
            }
        )
    return records


def _resolve_path_table(
    data: bytes,
    family: str,
    candidates: tuple[int, ...],
) -> tuple[int, list[dict[str, Any]]]:
    for addr in candidates:
        if addr + len(BOT_COLD_BOOT_USB_COMPONENTS) * 4 > len(data):
            continue
        try:
            records = _verify_path_table_at(data, addr, family)
        except FirmwarePackageError:
            continue
        return addr, records
    raise FirmwarePackageError(
        f"no valid 8-entry /x/{family}/... USB path table found at "
        + ", ".join(f"0x{c:08x}" for c in candidates)
    )


def _verify_dispatch_and_usb2_mgr(
    data: bytes,
    dispatch_addr: int,
    expected_boot_mode_getter: int,
    expected_normal_entry: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    op_mode1 = read_u16_at(data, dispatch_addr + 0x36, "BOT boot_mode == 1 test")
    op_mode5 = read_u16_at(data, dispatch_addr + 0x3A, "BOT boot_mode == 5 test")
    arg_mode1 = read_u16_at(data, dispatch_addr + 0x48, "BOT normal mode arg")
    arg_mode5 = read_u16_at(data, dispatch_addr + 0x5A, "BOT console mode arg")
    if op_mode1 != (SH4_COMPARE_IMMEDIATE_R0_BASE | 1):
        raise FirmwarePackageError(
            f"unexpected BOT boot_mode==1 opcode at 0x{dispatch_addr + 0x36:08x}: 0x{op_mode1:04x}"
        )
    if op_mode5 != (SH4_COMPARE_IMMEDIATE_R0_BASE | 5):
        raise FirmwarePackageError(
            f"unexpected BOT boot_mode==5 opcode at 0x{dispatch_addr + 0x3A:08x}: 0x{op_mode5:04x}"
        )
    if arg_mode1 != (SH4_MOVE_IMMEDIATE_R4_BASE | 0) or arg_mode5 != (
        SH4_MOVE_IMMEDIATE_R4_BASE | 1
    ):
        raise FirmwarePackageError("unexpected BOT normal/console mode call arguments")

    ready_addr = read_u32_at(data, dispatch_addr + 0x94, "BOT usb_ready_check literal")
    getter_addr = read_u32_at(data, dispatch_addr + 0x98, "BOT getBootMode literal")
    normal_addr = read_u32_at(data, dispatch_addr + 0x9C, "BOT normal_mode literal")
    if getter_addr != expected_boot_mode_getter:
        raise FirmwarePackageError(
            f"unexpected BOT getBootMode literal: 0x{getter_addr:08x} != 0x{expected_boot_mode_getter:08x}"
        )
    if normal_addr != expected_normal_entry:
        raise FirmwarePackageError(
            f"unexpected BOT normal_mode literal: 0x{normal_addr:08x} != 0x{expected_normal_entry:08x}"
        )

    usb2_mgr_addr = ready_addr - BOT_USB2_MGR_TO_READY_DELTA
    if usb2_mgr_addr < 0 or ready_addr + BOT_USB_READY_CHECK_SIZE > len(data):
        raise FirmwarePackageError("BOT USB2_mgr addresses out of bounds")
    usb2_hash = hashlib.sha256(
        data[usb2_mgr_addr : usb2_mgr_addr + BOT_USB2_MGR_ENTRY_SIZE]
    ).hexdigest()
    ready_hash = hashlib.sha256(
        data[ready_addr : ready_addr + BOT_USB_READY_CHECK_SIZE]
    ).hexdigest()
    if usb2_hash != BOT_USB2_MGR_ENTRY_SHA256:
        raise FirmwarePackageError(
            f"unexpected BOT usb2_mgr_entry hash at 0x{usb2_mgr_addr:08x}: {usb2_hash}"
        )
    if ready_hash != BOT_USB_READY_CHECK_SHA256:
        raise FirmwarePackageError(
            f"unexpected BOT usb_ready_check hash at 0x{ready_addr:08x}: {ready_hash}"
        )

    normal_banner_ptr = read_u32_at(
        data, expected_normal_entry + 0x5C, "BOT Normal mode banner pointer"
    )
    normal_banner = read_c_string_at(data, normal_banner_ptr, "BOT Normal mode banner")
    if normal_banner != " Normal mode!!\n":
        raise FirmwarePackageError(
            f"unexpected BOT Normal mode banner: {normal_banner!r}"
        )
    orch_literal = read_u32_at(
        data, expected_normal_entry + 0x60, "BOT orchestrator literal"
    )

    dispatch_info = {
        "dispatch_address": f"0x{dispatch_addr:08x}",
        "usb_ready_check_address": f"0x{ready_addr:08x}",
        "usb2_mgr_entry_address": f"0x{usb2_mgr_addr:08x}",
        "boot_mode_getter_address": f"0x{getter_addr:08x}",
        "boot_mode_1_test_address": f"0x{dispatch_addr + 0x36:08x}",
        "boot_mode_5_test_address": f"0x{dispatch_addr + 0x3A:08x}",
        "normal_mode_entry_address": f"0x{normal_addr:08x}",
        "normal_mode_banner": normal_banner,
        "normal_mode_argument": 0,
        "orchestrator_address": f"0x{orch_literal:08x}",
    }
    extra_regions = [
        {
            "id": "usb2_mgr_entry",
            "file_offset": f"0x{usb2_mgr_addr:08x}",
            "runtime_address": f"0x{usb2_mgr_addr:08x}",
            "size_bytes": BOT_USB2_MGR_ENTRY_SIZE,
            "sha256": usb2_hash,
        },
        {
            "id": "usb_ready_check",
            "file_offset": f"0x{ready_addr:08x}",
            "runtime_address": f"0x{ready_addr:08x}",
            "size_bytes": BOT_USB_READY_CHECK_SIZE,
            "sha256": ready_hash,
        },
    ]
    return dispatch_info, extra_regions


def _verify_installer_and_halt(
    data: bytes,
    family: str,
    offsets_by_id: dict[str, int],
    expected_eac_addr: int,
) -> tuple[dict[str, Any], dict[str, Any]]:
    installer_addr = offsets_by_id["usb_binary_installer"]
    wrapper_addr = offsets_by_id["usb_app_loader_wrapper"]
    halt_addr = offsets_by_id["usb_halt_loop"]
    load_base = read_u32_at(data, installer_addr + 0x154, "BOT APP load base")
    size_limit = read_u32_at(data, installer_addr + 0x158, "BOT APP size limit")
    eac_fn = read_u32_at(data, installer_addr + 0x164, "BOT APP EAC function")
    eac_start = read_u32_at(data, installer_addr + 0x168, "BOT APP EAC start")
    if load_base != BOT_USB_APP_LOAD_BASE or size_limit != BOT_USB_APP_SIZE_LIMIT:
        raise FirmwarePackageError(
            f"unexpected BOT APP load contract: base=0x{load_base:08x} limit=0x{size_limit:08x}"
        )
    if eac_fn != expected_eac_addr or eac_start != BOT_USB_APP_EAC_START:
        raise FirmwarePackageError(
            f"unexpected BOT APP EAC contract: fn=0x{eac_fn:08x} start=0x{eac_start:08x}"
        )

    triple_addr = read_u32_at(data, wrapper_addr + 0x14, "BOT APP target triple")
    target_paths = [
        read_c_string_at(
            data,
            read_u32_at(data, triple_addr + idx * 4, f"BOT APP target[{idx}]"),
            f"BOT APP target[{idx}]",
        )
        for idx in range(3)
    ]
    expected_targets = [
        f"/dev1/{family}/APP/APP.BIN",
        f"/dev1/{family}/APP/APP.TMP",
        f"/dev1/{family}/APP/APP.BAK",
    ]
    if target_paths != expected_targets:
        raise FirmwarePackageError(
            f"unexpected BOT APP targets for {family}: {target_paths}"
        )

    ok_mask = read_u16_at(data, halt_addr + 0x38, "BOT halt ok mask")
    period_ms = read_u16_at(data, halt_addr + 0x3A, "BOT halt period")
    err_mask = read_u32_at(data, halt_addr + 0x3C, "BOT halt err mask")
    led_mask = read_u32_at(data, halt_addr + 0x40, "BOT halt led mask")
    if (
        ok_mask != BOT_USB_HALT_OK_MASK
        or period_ms != BOT_USB_HALT_PERIOD_MS
        or err_mask != BOT_USB_HALT_ERR_MASK
        or led_mask != BOT_USB_HALT_LED_MASK
    ):
        raise FirmwarePackageError("unexpected BOT halt-loop constants")

    installer_contract = {
        "wrapper_address": f"0x{wrapper_addr:08x}",
        "installer_address": f"0x{installer_addr:08x}",
        "load_buffer_address": f"0x{load_base:08x}",
        "max_file_size_bytes": size_limit,
        "eac_function_address": f"0x{eac_fn:08x}",
        "eac_start_address": f"0x{eac_start:08x}",
        "target_triple_address": f"0x{triple_addr:08x}",
        "target_paths": target_paths,
        "writes_bin_and_bak_via_tmp": True,
        "wipes_existing_app_dir_before_write": True,
    }
    halt_contract = {
        "handler_address": f"0x{halt_addr:08x}",
        "success_led_pattern": f"0x{ok_mask:04x}",
        "error_led_pattern": f"0x{err_mask:04x}",
        "led_mask": f"0x{led_mask:04x}",
        "blink_period_ms": period_ms,
        "behavior_without_skin_or_bot": (
            "Enters an intentional infinite halt loop without launching APP.BIN; "
            "remove the USB drive and cycle IGN so normal boot runs the new APP.BIN."
        ),
    }
    return installer_contract, halt_contract


def parse_bot_cold_boot_usb(
    data: bytes,
    family: str,
    *,
    is_x2j: bool = False,
) -> dict[str, Any]:
    """Verify hash-bound cold-boot USB loader chain on EU BOT or X2J90012 Bank 0."""
    reviewed_regions: list[dict[str, Any]] = []
    offsets_by_id: dict[str, int] = {}
    for name, eu_off, size, x2j_delta, expected_sha in BOT_COLD_BOOT_USB_FIXED_REGIONS:
        off = eu_off + (x2j_delta if is_x2j else 0)
        if off + size > len(data):
            raise FirmwarePackageError(
                f"BOT input truncated before cold-boot USB region {name}"
            )
        digest = hashlib.sha256(data[off : off + size]).hexdigest()
        if digest != expected_sha:
            raise FirmwarePackageError(
                f"unexpected BOT cold-boot USB region {name} at 0x{off:08x}: {digest}"
            )
        offsets_by_id[name] = off
        reviewed_regions.append(
            {
                "id": name,
                "file_offset": f"0x{off:08x}",
                "runtime_address": f"0x{off:08x}",
                "size_bytes": size,
                "sha256": digest,
            }
        )

    boot_mode_getter = 0x0001F468 if is_x2j else 0x0001F37C
    eac_addr = 0x0001C158 if is_x2j else 0x0001C1A0
    dispatch_info, extra_regions = _verify_dispatch_and_usb2_mgr(
        data,
        offsets_by_id["usb_boot_dispatch"],
        boot_mode_getter,
        offsets_by_id["usb_normal_mode_entry"],
    )
    reviewed_regions.extend(extra_regions)
    if dispatch_info["orchestrator_address"] != (
        f"0x{offsets_by_id['usb_loading_orchestrator']:08x}"
    ):
        raise FirmwarePackageError("BOT normal_mode orchestrator pointer mismatch")

    table_candidates = (
        (X2J_BOT_USB_PATH_TABLE_ADDRESS,)
        if is_x2j
        else EU_BOT_USB_PATH_TABLE_CANDIDATES
    )
    path_table_addr, path_records = _resolve_path_table(data, family, table_candidates)
    installer_contract, halt_contract = _verify_installer_and_halt(
        data,
        family,
        offsets_by_id,
        eac_addr,
    )

    return {
        "address_model": (
            "The reviewed first flash bank is mapped at zero, so its runtime addresses "
            "equal BOT file offsets."
        ),
        "family": family,
        "reviewed_regions": reviewed_regions,
        "dispatch": dispatch_info,
        "path_table": {
            "address": f"0x{path_table_addr:08x}",
            "entry_count": len(path_records),
            "records": path_records,
        },
        "first_regular_file_scanner": {
            "handler_address": f"0x{offsets_by_id['usb_first_regular_file']:08x}",
            "directory_scanner_address": f"0x{offsets_by_id['usb_dir_scanner']:08x}",
            "skips_only": [".", ".."],
            "single_file_components": ["APP", "DSP", "XTP", "BOT"],
            "directory_tree_components": ["LANG", "ECU_UP", "SKIN", "CNFTBL"],
            "dotfile_hazard": (
                "Selects the first non-dot/dotdot regular file in directory order; "
                "hidden macOS AppleDouble files (._*) will be picked up and fail checksum."
            ),
        },
        "foreign_family_cleanup": {
            "handler_address": f"0x{offsets_by_id['foreign_family_cleanup']:08x}",
            "preserves_family": family,
            "target_root": "/dev1/",
        },
        "app_installer": installer_contract,
        "halt_completion": halt_contract,
    }


def _verify_x2j_cross_family_code_parity(data: bytes) -> dict[str, Any]:
    """Verify X2J90012 Bank 0 matches EU BOT across recovery, restart, boot-mode, and predicate."""
    checks: list[
        tuple[str, tuple[tuple[str, int, int], ...], dict[str, str], dict[str, int]]
    ] = [
        (
            "early_application_recovery",
            BOT_APPLICATION_RECOVERY_REGIONS,
            BOT_APPLICATION_RECOVERY_HASHES,
            dict.fromkeys(
                (name for name, _, _ in BOT_APPLICATION_RECOVERY_REGIONS), -0x3BC
            ),
        ),
        (
            "restart_handoff",
            BOT_RESTART_HANDOFF_REGIONS,
            BOT_RESTART_HANDOFF_HASHES,
            {
                "restart_vector": 0,
                "loading_mode_marker_consumer": -0x48,
                "reset_wrapper_code": -0x590,
                "reset_primitive": -0x3BC,
            },
        ),
        (
            "boot_mode",
            BOT_BOOT_MODE_REGIONS,
            BOT_BOOT_MODE_HASHES,
            {
                "system_initializer": -0x48,
                "boot_mode_getter": 0xEC,
                "boot_mode_setter": 0xEC,
                "boot_mode_decoder": 0xEC,
                "debug_run_message_command": -0x590,
                "removable_source_selector": -0x3BC,
            },
        ),
        (
            "startup_predicate",
            BOT_STARTUP_PREDICATE_REGIONS,
            BOT_STARTUP_PREDICATE_HASHES,
            {
                "sram_system_block_initializer": -0x48,
                "sram_run_mode_setter": -0x48,
                "sram_run_mode_getter": -0x48,
                "startup_predicate_reader": -0x48,
                "startup_predicate_writer": -0x48,
                "backup_region_registrar": -0x48,
                "backup_region_lookup": -0x48,
                "sram_system_block_binder": -0x48,
                "predicate_reader_wrapper": -0x3BC,
                "usb_component_loader": -0x3BC,
                "usb_loading_orchestrator": -0x3BC,
                "predicate_clear_path": -0x3BC,
            },
        ),
    ]
    summary: dict[str, Any] = {}
    for group_name, regions, expected_hashes, deltas in checks:
        matched: list[dict[str, Any]] = []
        for name, eu_off, size in regions:
            x2j_off = eu_off + deltas[name]
            digest = hashlib.sha256(data[x2j_off : x2j_off + size]).hexdigest()
            if digest != expected_hashes[name]:
                raise FirmwarePackageError(
                    f"X2J90012 parity mismatch in {group_name}/{name} at 0x{x2j_off:08x}"
                )
            matched.append(
                {
                    "id": name,
                    "eu_address": f"0x{eu_off:08x}",
                    "x2j_address": f"0x{x2j_off:08x}",
                    "size_bytes": size,
                    "sha256": digest,
                }
            )
        summary[group_name] = {
            "region_count": len(matched),
            "all_byte_identical_to_eu": True,
            "regions": matched,
        }
    return summary


def _load_owned_nor_crc_map(nor_crc_map_path: Path) -> dict[int, int]:
    if not nor_crc_map_path.is_file():
        raise FirmwarePackageError(
            f"owned NOR CRC-32 map not found: {nor_crc_map_path}"
        )
    try:
        payload = json.loads(nor_crc_map_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise FirmwarePackageError(
            f"cannot read owned NOR CRC-32 map {nor_crc_map_path}: {error}"
        ) from error
    sectors = payload.get("sectors")
    if not isinstance(sectors, list) or not sectors:
        raise FirmwarePackageError(
            f"owned NOR CRC-32 map {nor_crc_map_path} has no valid 'sectors' list"
        )
    expected_by_addr: dict[int, int] = {}
    for entry in sectors:
        if not isinstance(entry, dict) or "addr" not in entry or "crc32" not in entry:
            raise FirmwarePackageError(f"invalid sector entry in {nor_crc_map_path}")
        try:
            addr = int(str(entry["addr"]), 0)
            crc = int(str(entry["crc32"]), 0)
        except ValueError as error:
            raise FirmwarePackageError(
                f"invalid numeric sector entry in {nor_crc_map_path}: {entry!r}"
            ) from error
        if addr in expected_by_addr:
            raise FirmwarePackageError(
                f"duplicate sector address 0x{addr:08x} in owned NOR CRC-32 map"
            )
        expected_by_addr[addr] = crc
    return expected_by_addr


def _verify_owned_nor_crc_map(data: bytes, nor_crc_map_path: Path) -> dict[str, Any]:
    expected_by_addr = _load_owned_nor_crc_map(nor_crc_map_path)
    sector_count = X2J_BOT_BANK0_SIZE // 0x10000
    for idx in range(sector_count):
        sec_addr = 0xA0000000 + idx * 0x10000
        if sec_addr not in expected_by_addr:
            raise FirmwarePackageError(
                f"owned NOR CRC-32 map is missing Bank 0 sector {idx} (0x{sec_addr:08x})"
            )
        actual_crc = zlib.crc32(data[idx * 0x10000 : (idx + 1) * 0x10000]) & 0xFFFFFFFF
        expected_crc = expected_by_addr[sec_addr]
        if actual_crc != expected_crc:
            raise FirmwarePackageError(
                f"X2J90012 sector {idx} (0x{sec_addr:08x}) CRC mismatch: "
                f"0x{actual_crc:08x} != 0x{expected_crc:08x}"
            )
    return {
        "sector_size_bytes": 0x10000,
        "verified_sector_count": sector_count,
        "address_range": "0xa0000000..0xa017ffff",
        "all_sectors_match_hardware_crc32_map": True,
    }


def parse_owned_x2j_bot_cold_boot_usb(
    data: bytes,
    nor_crc_map_path: Path | None = None,
) -> dict[str, Any]:
    """Verify dumped owned X2J90012 NOR Flash Bank 0 (0xa0000000..0xa017ffff)."""
    if len(data) != X2J_BOT_BANK0_SIZE:
        raise FirmwarePackageError(
            f"expected {X2J_BOT_BANK0_SIZE}-byte X2J90012 Bank 0 image, got {len(data)}"
        )
    cmpl = read_u32_at(data, 0x11000, "X2J90012 Bank 0 CMPL marker")
    if cmpl != X2J_BOT_CMPL_MAGIC:
        raise FirmwarePackageError(
            f"unexpected X2J90012 Bank 0 marker at 0x11000: 0x{cmpl:08x}"
        )
    version = read_ascii_at(data, 0x110DC, 16, "X2J90012 version")
    if version != X2J_BOT_VERSION:
        raise FirmwarePackageError(
            f"unexpected X2J90012 version at 0x110dc: {version!r}"
        )
    sector0_crc = zlib.crc32(data[:0x10000]) & 0xFFFFFFFF
    if sector0_crc != X2J_BOT_SECTOR0_CRC32:
        raise FirmwarePackageError(
            f"unexpected X2J90012 sector 0 CRC-32: 0x{sector0_crc:08x}"
        )

    nor_verification = (
        _verify_owned_nor_crc_map(data, nor_crc_map_path)
        if nor_crc_map_path is not None
        else None
    )

    cold_boot = parse_bot_cold_boot_usb(data, "X2J", is_x2j=True)
    parity = _verify_x2j_cross_family_code_parity(data)
    return {
        "image_id": "x2j-bot-x2j90012",
        "version": version,
        "family": "X2J",
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "crc32": f"0x{zlib.crc32(data) & 0xFFFFFFFF:08x}",
        "sector0_stub_crc32": f"0x{sector0_crc:08x}",
        "sector0_stub_matches_eu_bot0001": True,
        "cmpl_marker": "0x434d504c",
        "nor_sector_verification": nor_verification,
        "cold_boot_usb_loader": cold_boot,
        "eu_code_parity": parity,
    }


def _verify_owned_bot_against_eu(
    owned_bot_path: Path | None,
    nor_crc_map_path: Path | None,
    reference_hashes: dict[str, str],
) -> dict[str, Any] | None:
    if owned_bot_path is None:
        if nor_crc_map_path is not None:
            raise FirmwarePackageError(
                f"--owned-nor-crc-map ({nor_crc_map_path}) requires --owned-bot"
            )
        return None
    if not owned_bot_path.is_file():
        raise FirmwarePackageError(f"owned X2J BOT image not found: {owned_bot_path}")
    owned_x2j_bot = parse_owned_x2j_bot_cold_boot_usb(
        owned_bot_path.read_bytes(), nor_crc_map_path=nor_crc_map_path
    )
    x2j_hashes = {
        str(r["id"]): str(r["sha256"])
        for r in owned_x2j_bot["cold_boot_usb_loader"]["reviewed_regions"]
    }
    if x2j_hashes != reference_hashes:
        raise FirmwarePackageError(
            "X2J90012 cold-boot USB loader regions do not match EU BOT hashes"
        )
    return owned_x2j_bot


def build_cold_boot_usb_loader(
    iso_sets: list[IsoAnalysis],
    owned_bot_path: Path | None = None,
    nor_crc_map_path: Path | None = None,
) -> dict[str, Any]:
    """Assemble cross-image cold-boot USB loader evidence across EU BOTs and X2J90012."""
    bots: list[dict[str, Any]] = []
    reference_hashes: dict[str, str] | None = None
    path_tables: list[dict[str, Any]] = []
    for iso in iso_sets:
        for family in iso.report["families"]:
            loader = family["bot"].get("cold_boot_usb_loader")
            if not isinstance(loader, dict):
                raise FirmwarePackageError(
                    f"BOT {iso.report['id']} {family['family']} lacks cold-boot USB evidence"
                )
            hashes = {
                str(r["id"]): str(r["sha256"]) for r in loader["reviewed_regions"]
            }
            if reference_hashes is None:
                reference_hashes = hashes
            elif hashes != reference_hashes:
                raise FirmwarePackageError(
                    "European BOT cold-boot USB loader code is not identical"
                )
            bots.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "path": family["bot"]["path"],
                    "version": family["bot"]["version"],
                    "sha256": family["bot"]["sha256"],
                    "usb2_mgr_entry_address": loader["dispatch"][
                        "usb2_mgr_entry_address"
                    ],
                    "path_table_address": loader["path_table"]["address"],
                }
            )
            path_tables.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "address": loader["path_table"]["address"],
                    "paths": [rec["path"] for rec in loader["path_table"]["records"]],
                }
            )
    if len(bots) != 6 or reference_hashes is None:
        raise FirmwarePackageError(
            f"expected six European BOT cold-boot USB inputs, found {len(bots)}"
        )

    owned_x2j_bot = _verify_owned_bot_against_eu(
        owned_bot_path, nor_crc_map_path, reference_hashes
    )
    reference_loader = iso_sets[0].report["families"][1]["bot"]["cold_boot_usb_loader"]
    lead = (
        "All six European BOT images and the owned hardware-dumped X2J90012 NOR Flash "
        "Bank 0 image contain byte-identical code across all 15 reviewed cold-boot USB "
        "loader regions. Production boot_mode == 1 is explicitly tested by "
        "usb_boot_dispatch (0x00026db8 in EU / 0x00026828 in X2J90012)"
        if owned_x2j_bot is not None
        else "All six European BOT images contain byte-identical code across all 15 reviewed "
        "cold-boot USB loader regions (owned X2J90012 Bank 0 was not supplied to this run). "
        "Production boot_mode == 1 is explicitly tested by usb_boot_dispatch (0x00026db8 in EU)"
    )
    return {
        "acquired_eu_bot_count": len(bots),
        "acquired_eu_bots": bots,
        "identical_code_across_all_eu_bots": True,
        "owned_x2j_bot_verified": owned_x2j_bot is not None,
        "identical_code_between_eu_and_owned_x2j_bot": (
            True if owned_x2j_bot is not None else None
        ),
        "eu_reference_regions": reference_loader["reviewed_regions"],
        "eu_reference_dispatch": reference_loader["dispatch"],
        "eu_reference_app_installer": reference_loader["app_installer"],
        "eu_reference_halt_completion": reference_loader["halt_completion"],
        "eu_path_tables": path_tables,
        "owned_x2j_bot": owned_x2j_bot,
        "safety_constraints": [
            "Deletes /dev1/<FAMILY>/APP (APP.BIN and APP.BAK) before reading or EAC-checking the USB file; cannot back up an unknown stock APP.BIN.",
            "Recursively deletes every visible subdirectory (S_IFDIR) under /dev1/ whose name differs from <FAMILY> (without filtering by family-name format) via foreign_family_cleanup before usb_component_loader and before APP0001 size/EAC checks.",
            "First-regular-file scanner skips only '.' and '..'; hidden macOS AppleDouble files (._*) break APP loading unless excluded.",
            "BOT/ and SKIN/ directories must be omitted to keep NOR Flash untouched and avoid triggering PUD_PromUSBLoader.",
            "Without BOT/ or SKIN/, the loader halts indefinitely in usb_halt_loop (0x5555 LED blink); remove USB and cycle IGN to boot the new APP.BIN.",
        ],
        "conclusion": (
            f"{lead}, which dispatches Normal mode!! -> usb_loading_orchestrator -> "
            "8-directory /x/<FAMILY>/... scan -> EAC-validated double write to "
            "APP.BIN and APP.BAK -> intentional halt loop."
        ),
    }

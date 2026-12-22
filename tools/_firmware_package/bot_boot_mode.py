"""BOT boot-mode decoder and loader-state verification."""

from __future__ import annotations

import hashlib
from typing import Any

from tools._firmware_package.bot_constants import (
    APP_BOOT_MODE_STATE_ADDRESSES,
    BOT_BOOT_MODE_CALL_SITES,
    BOT_BOOT_MODE_CODE_STATE,
    BOT_BOOT_MODE_COMMAND_HANDLER,
    BOT_BOOT_MODE_COMMAND_SELECTOR,
    BOT_BOOT_MODE_COMMAND_TABLE_SLOTS,
    BOT_BOOT_MODE_COMMAND_TABLE_TEXT,
    BOT_BOOT_MODE_COMMAND_TEXT,
    BOT_BOOT_MODE_COMMAND_TEXT_SITE,
    BOT_BOOT_MODE_DEBUG_ARGUMENT_MOVE_SITE,
    BOT_BOOT_MODE_DEBUG_ARGUMENT_SITE,
    BOT_BOOT_MODE_DEBUG_ARGUMENT_VALUE,
    BOT_BOOT_MODE_DEVICE_SOURCE_SITE,
    BOT_BOOT_MODE_GUARD,
    BOT_BOOT_MODE_HASHES,
    BOT_BOOT_MODE_LITERALS,
    BOT_BOOT_MODE_REGIONS,
    BOT_BOOT_MODE_REGISTER,
    BOT_BOOT_MODE_REMOVABLE_SOURCE_SITE,
    BOT_BOOT_MODE_REMOVABLE_TEST_MODE,
    BOT_BOOT_MODE_REMOVABLE_TEST_SITE,
    BOT_BOOT_MODE_SELECTOR_CASE_BASE,
    BOT_BOOT_MODE_SELECTOR_CASE_BYTES,
    BOT_BOOT_MODE_SELECTOR_CODE_SLOT,
    BOT_BOOT_MODE_SELECTOR_DEFAULT_SITES,
    BOT_BOOT_MODE_SELECTOR_MAP,
    BOT_BOOT_MODE_SELECTOR_MASK,
    BOT_BOOT_MODE_SELECTOR_MODE_SLOT,
    BOT_BOOT_MODE_SELECTOR_STATE,
    BOT_BOOT_MODE_STATE,
    SH4_COMPARE_IMMEDIATE_R0_BASE,
    SH4_MOVE_IMMEDIATE_R1_BASE,
    SH4_MOVE_IMMEDIATE_R10_BASE,
    SH4_MOVE_R10_TO_R4,
)
from tools._firmware_package.bot_predicate import (
    count_aligned_words,
    verify_indirect_call_through_pool,
)
from tools._firmware_package.iso import (
    FirmwarePackageError,
    read_c_string_at,
    read_u16_at,
    read_u32_at,
)


def _verify_boot_mode_regions_and_literals(
    data: bytes,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    reviewed_regions = []
    for name, offset, size in BOT_BOOT_MODE_REGIONS:
        digest = hashlib.sha256(data[offset : offset + size]).hexdigest()
        if digest != BOT_BOOT_MODE_HASHES[name]:
            raise FirmwarePackageError(
                f"unexpected BOT boot-mode region {name}: {digest}"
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
    for offset, expected in BOT_BOOT_MODE_LITERALS.items():
        actual = read_u32_at(data, offset, f"BOT boot-mode literal at 0x{offset:08x}")
        if actual != expected:
            raise FirmwarePackageError(
                f"unexpected BOT boot-mode literal at 0x{offset:08x}: 0x{actual:08x}"
            )
        verified_literals.append(
            {
                "file_offset": f"0x{offset:08x}",
                "value": f"0x{actual:08x}",
            }
        )
    return reviewed_regions, verified_literals


def _verify_boot_mode_selector_map(data: bytes) -> list[dict[str, Any]]:
    selector_map = []
    for index, (selector, mode, code) in enumerate(BOT_BOOT_MODE_SELECTOR_MAP):
        case = (
            BOT_BOOT_MODE_SELECTOR_CASE_BASE + index * BOT_BOOT_MODE_SELECTOR_CASE_BYTES
        )
        code_site = case + BOT_BOOT_MODE_SELECTOR_CODE_SLOT
        mode_site = case + BOT_BOOT_MODE_SELECTOR_MODE_SLOT
        code_move = read_u16_at(
            data, code_site, f"BOT boot-mode code at 0x{code_site:08x}"
        )
        mode_move = read_u16_at(
            data, mode_site, f"BOT boot-mode value at 0x{mode_site:08x}"
        )
        if code_move != SH4_MOVE_IMMEDIATE_R1_BASE | code:
            raise FirmwarePackageError(
                f"unexpected BOT boot-mode code immediate at 0x{code_site:08x}: "
                f"0x{code_move:04x}"
            )
        if mode_move != SH4_MOVE_IMMEDIATE_R1_BASE | mode:
            raise FirmwarePackageError(
                f"unexpected BOT boot-mode value immediate at 0x{mode_site:08x}: "
                f"0x{mode_move:04x}"
            )
        selector_map.append(
            {
                "selector": f"0x{selector:02x}",
                "mode": mode,
                "code": f"0x{code:02x}",
                "case_address": f"0x{case:08x}",
            }
        )
    for site in BOT_BOOT_MODE_SELECTOR_DEFAULT_SITES:
        default_move = read_u16_at(data, site, f"BOT boot-mode default at 0x{site:08x}")
        if default_move != SH4_MOVE_IMMEDIATE_R1_BASE:
            raise FirmwarePackageError(
                f"unexpected BOT boot-mode default immediate at 0x{site:08x}: "
                f"0x{default_move:04x}"
            )
    return selector_map


def _verify_boot_mode_debug_command(data: bytes) -> tuple[int, str, str]:
    for name, address, pool_offset, target in BOT_BOOT_MODE_CALL_SITES:
        verify_indirect_call_through_pool(
            data, address, pool_offset, target, f"BOT boot-mode call {name}"
        )
    argument_move = read_u16_at(
        data, BOT_BOOT_MODE_DEBUG_ARGUMENT_SITE, "BOT boot-mode debug argument"
    )
    if (
        argument_move
        != SH4_MOVE_IMMEDIATE_R10_BASE | BOT_BOOT_MODE_DEBUG_ARGUMENT_VALUE
    ):
        raise FirmwarePackageError(
            f"unexpected BOT boot-mode debug argument: 0x{argument_move:04x}"
        )
    argument_transfer = read_u16_at(
        data, BOT_BOOT_MODE_DEBUG_ARGUMENT_MOVE_SITE, "BOT boot-mode debug transfer"
    )
    if argument_transfer != SH4_MOVE_R10_TO_R4:
        raise FirmwarePackageError(
            f"unexpected BOT boot-mode debug transfer: 0x{argument_transfer:04x}"
        )

    table_slots = [
        slot
        for slot in BOT_BOOT_MODE_COMMAND_TABLE_SLOTS
        if read_u32_at(data, slot, f"BOT debug command slot at 0x{slot:08x}")
        == BOT_BOOT_MODE_COMMAND_HANDLER
    ]
    if len(table_slots) != 1:
        raise FirmwarePackageError(
            "BOT debug command table does not hold exactly one boot-mode command entry"
        )
    table_slot = table_slots[0]
    table_text_pointer = read_u32_at(
        data, table_slot + 4, "BOT debug command description"
    )
    table_text = read_c_string_at(
        data, table_text_pointer, "BOT debug command description"
    )
    if table_text != BOT_BOOT_MODE_COMMAND_TABLE_TEXT:
        raise FirmwarePackageError(
            f"unexpected BOT debug command description: {table_text!r}"
        )
    command_text_pointer = read_u32_at(
        data, BOT_BOOT_MODE_COMMAND_TEXT_SITE, "BOT boot-mode command text"
    )
    command_text = read_c_string_at(
        data, command_text_pointer, "BOT boot-mode command text"
    )
    if command_text != BOT_BOOT_MODE_COMMAND_TEXT:
        raise FirmwarePackageError(
            f"unexpected BOT boot-mode command text: {command_text!r}"
        )
    return table_slot, table_text, command_text


def _verify_boot_mode_sources(data: bytes, family: str) -> tuple[str, str]:
    removable_pointer = read_u32_at(
        data, BOT_BOOT_MODE_REMOVABLE_SOURCE_SITE, "BOT removable skin source"
    )
    removable_source = read_c_string_at(
        data, removable_pointer, "BOT removable skin source"
    )
    if removable_source != f"/x/{family}/SKIN":
        raise FirmwarePackageError(
            f"unexpected BOT removable skin source: {removable_source}"
        )
    device_pointer = read_u32_at(
        data, BOT_BOOT_MODE_DEVICE_SOURCE_SITE, "BOT device skin source"
    )
    device_source = read_c_string_at(data, device_pointer, "BOT device skin source")
    if device_source != f"/dev1/{family}/SKIN":
        raise FirmwarePackageError(
            f"unexpected BOT device skin source: {device_source}"
        )
    removable_test = read_u16_at(
        data, BOT_BOOT_MODE_REMOVABLE_TEST_SITE, "BOT removable source test"
    )
    if (
        removable_test
        != SH4_COMPARE_IMMEDIATE_R0_BASE | BOT_BOOT_MODE_REMOVABLE_TEST_MODE
    ):
        raise FirmwarePackageError(
            f"unexpected BOT removable source test: 0x{removable_test:04x}"
        )
    return removable_source, device_source


def parse_bot_boot_mode(data: bytes, family: str) -> dict[str, Any]:
    region_end = max(offset + size for _name, offset, size in BOT_BOOT_MODE_REGIONS)
    literal_end = max(BOT_BOOT_MODE_LITERALS) + 4
    slot_end = max(BOT_BOOT_MODE_COMMAND_TABLE_SLOTS) + 8
    if len(data) < max(region_end, literal_end, slot_end):
        raise FirmwarePackageError("BOT input does not contain the boot-mode code")

    reviewed_regions, verified_literals = _verify_boot_mode_regions_and_literals(data)
    selector_map = _verify_boot_mode_selector_map(data)
    table_slot, table_text, command_text = _verify_boot_mode_debug_command(data)
    removable_source, device_source = _verify_boot_mode_sources(data, family)

    application_state_addresses = []
    for address in APP_BOOT_MODE_STATE_ADDRESSES:
        occurrences = count_aligned_words(data, address)
        if occurrences:
            raise FirmwarePackageError(
                f"BOT image references application boot-mode address 0x{address:08x}"
            )
        application_state_addresses.append(
            {"address": f"0x{address:08x}", "aligned_word_occurrences": occurrences}
        )

    return {
        "address_model": (
            "The reviewed first flash bank is mapped at zero, so its runtime addresses "
            "equal BOT file offsets."
        ),
        "reviewed_regions": reviewed_regions,
        "verified_literals": verified_literals,
        "source_register": {
            "address": f"0x{BOT_BOOT_MODE_REGISTER:08x}",
            "width_bits": 16,
            "selector_mask": f"0x{BOT_BOOT_MODE_SELECTOR_MASK:02x}",
            "selector_rule": (
                "The decoder reads the register once, inverts it, and keeps mask bits 3 to 5 "
                "as the selector."
            ),
            "selector_for_mode_one": "0x00",
            "required_register_bits_set": [3, 4, 5],
        },
        "selector_map": selector_map,
        "loader_state": {
            "state_address": f"0x{BOT_BOOT_MODE_STATE:08x}",
            "one_shot_guard_address": f"0x{BOT_BOOT_MODE_GUARD:08x}",
            "selector_state_address": f"0x{BOT_BOOT_MODE_SELECTOR_STATE:08x}",
            "code_state_address": f"0x{BOT_BOOT_MODE_CODE_STATE:08x}",
            "decoder_address": "0x0001f3c0",
            "getter_address": "0x0001f37c",
            "setter_address": "0x0001f390",
            "decode_runs_once_per_start": True,
            "unavailable_mode": 0,
        },
        "system_initializer": {
            "address": "0x0001c2f4",
            "decode_call_address": "0x0001c2fc",
            "decode_pool_address": "0x0001c3b8",
            "decode_is_first_call": True,
        },
        "loader_setter_reference": {
            "handler_address": f"0x{BOT_BOOT_MODE_COMMAND_HANDLER:08x}",
            "command_table_slot": f"0x{table_slot:08x}",
            "command_description": table_text,
            "command_selector": BOT_BOOT_MODE_COMMAND_SELECTOR,
            "command_text": command_text,
            "call_address": "0x00029282",
            "pool_address": "0x00029360",
            "argument": BOT_BOOT_MODE_DEBUG_ARGUMENT_VALUE,
            "writes_loader_state_only": True,
        },
        "removable_source_selection": {
            "selector_address": "0x000307d8",
            "getter_pool_address": "0x000308f8",
            "test_address": f"0x{BOT_BOOT_MODE_REMOVABLE_TEST_SITE:08x}",
            "test_mode": BOT_BOOT_MODE_REMOVABLE_TEST_MODE,
            "removable_source": removable_source,
            "device_source": device_source,
        },
        "application_state_addresses": application_state_addresses,
        "references_application_boot_mode_state": False,
        "scope_boundary": (
            "This evidence comes from acquired European loader images. It establishes the "
            "loader boot-mode source and the loader-private state it writes, and it does not "
            "establish the external register state of the owned unit or the behavior of an "
            "X2J loader."
        ),
    }

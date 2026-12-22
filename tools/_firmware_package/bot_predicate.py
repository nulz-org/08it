"""SH-4 instruction probes and BOT startup-predicate verification."""

from __future__ import annotations

import hashlib
import struct
from typing import Any

from tools._firmware_package.bot_constants import (
    BOT_SKIN_STATUS_GETTER,
    BOT_SKIN_STATUS_SETTER,
    BOT_STARTUP_PREDICATE_CALL_SITES,
    BOT_STARTUP_PREDICATE_FAMILY_TOKEN_SITE,
    BOT_STARTUP_PREDICATE_FIELD_LITERALS,
    BOT_STARTUP_PREDICATE_HASHES,
    BOT_STARTUP_PREDICATE_LITERALS,
    BOT_STARTUP_PREDICATE_REGIONS,
    BOT_STARTUP_PREDICATE_SIGNATURE,
    BOT_STARTUP_PREDICATE_STAGE_ROOT_LITERAL,
    BOT_STARTUP_PREDICATE_STAGES,
    BOT_STARTUP_PREDICATE_STAGING_CALL_SITES,
    BOT_STARTUP_PREDICATE_TEXTS,
    BOT_STARTUP_PREDICATE_VERSION_LOCAL_GROUPS,
    BOT_STARTUP_PREDICATE_WRITER_ADDRESS,
    BOT_STARTUP_PREDICATE_WRITER_LOAD_SITES,
    BOT_STARTUP_PREDICATE_WRITER_POOL_SITES,
    SH4_BRA_OPCODE,
    SH4_BSR_OPCODE,
    SH4_JSR_INDIRECT_R1,
    SH4_LOAD_POOL_BASE,
    SH4_LOAD_POOL_R1_BASE,
    SH4_LOAD_POOL_REACH_BYTES,
    SH4_MOVE_IMMEDIATE_R4_BASE,
    SH4_PC_RELATIVE_DISPLACEMENT_BITS,
)
from tools._firmware_package.iso import (
    FirmwarePackageError,
    read_ascii_at,
    read_c_string_at,
    read_u16_at,
    read_u32_at,
)


def find_aligned_word_sites(data: bytes, value: int) -> list[int]:
    """Return every naturally aligned offset whose stored word equals value."""
    encoded = struct.pack("<I", value)
    sites = []
    position = data.find(encoded)
    while position >= 0:
        if position % 4 == 0:
            sites.append(position)
        position = data.find(encoded, position + 1)
    return sites


def count_aligned_words(data: bytes, value: int) -> int:
    return len(find_aligned_word_sites(data, value))


def find_pc_relative_branch_sites(data: bytes, target: int) -> list[dict[str, Any]]:
    """Return every SH-4 bsr or bra site whose displacement reaches target."""
    reach = 1 << SH4_PC_RELATIVE_DISPLACEMENT_BITS
    span = reach + 0x10
    first = max(0, target - span) & ~1
    last = min(len(data) - 2, target + span)
    sites = []
    for offset in range(first, last + 1, 2):
        word = read_u16_at(data, offset, f"branch probe at 0x{offset:08x}")
        opcode = word & 0xF000
        if opcode not in (SH4_BRA_OPCODE, SH4_BSR_OPCODE):
            continue
        displacement = word & (reach - 1)
        if displacement & (reach >> 1):
            displacement -= reach
        if offset + 4 + displacement * 2 != target:
            continue
        sites.append(
            {
                "address": f"0x{offset:08x}",
                "instruction": "bra" if opcode == SH4_BRA_OPCODE else "bsr",
            }
        )
    return sites


def find_pool_load_sites(data: bytes, pool_offset: int) -> list[dict[str, Any]]:
    """Return every SH-4 32-bit pool load whose displacement resolves to pool_offset."""
    first = max(0, pool_offset - SH4_LOAD_POOL_REACH_BYTES - 8) & ~1
    sites = []
    for offset in range(first, pool_offset, 2):
        word = read_u16_at(data, offset, f"pool load probe at 0x{offset:08x}")
        if word & 0xF000 != SH4_LOAD_POOL_BASE:
            continue
        if (offset & ~3) + 4 + (word & 0x00FF) * 4 != pool_offset:
            continue
        sites.append(
            {
                "address": f"0x{offset:08x}",
                "register": f"r{(word >> 8) & 0x000F}",
            }
        )
    return sites


def verify_indirect_call_through_pool(
    data: bytes, address: int, pool_offset: int, target: int, field: str
) -> None:
    load = read_u16_at(data, address, f"{field} pool load")
    if load & 0xFF00 != SH4_LOAD_POOL_R1_BASE:
        raise FirmwarePackageError(f"{field} does not load its target into r1")
    resolved = (address & ~3) + 4 + (load & 0x00FF) * 4
    if resolved != pool_offset:
        raise FirmwarePackageError(
            f"{field} resolves pool address 0x{resolved:08x} instead of 0x{pool_offset:08x}"
        )
    call = read_u16_at(data, address + 2, f"{field} call")
    if call != SH4_JSR_INDIRECT_R1:
        raise FirmwarePackageError(f"{field} is not an indirect call")
    actual = read_u32_at(data, pool_offset, f"{field} target")
    if actual != target:
        raise FirmwarePackageError(
            f"{field} reaches 0x{actual:08x} instead of 0x{target:08x}"
        )


def _verify_writer_load_sites(
    data: bytes,
    observed: dict[int, tuple[int, str]],
) -> list[dict[str, Any]]:
    load_sites = []
    for name, address, pool_offset in BOT_STARTUP_PREDICATE_WRITER_LOAD_SITES:
        actual_pool, register = observed[address]
        if actual_pool != pool_offset:
            raise FirmwarePackageError(
                f"BOT predicate load {name} resolves pool 0x{actual_pool:08x}"
            )
        if register != "r1":
            raise FirmwarePackageError(
                f"BOT predicate load {name} selects {register} instead of r1"
            )
        call = read_u16_at(data, address + 2, f"BOT predicate call after {name}")
        if call != SH4_JSR_INDIRECT_R1:
            raise FirmwarePackageError(
                f"BOT predicate load {name} is not followed by an indirect call"
            )
        load_sites.append(
            {
                "id": name,
                "address": f"0x{address:08x}",
                "register": register,
                "pool_address": f"0x{pool_offset:08x}",
                "call_address": f"0x{address + 2:08x}",
            }
        )
    return load_sites


def verify_startup_predicate_writer_reachability(data: bytes) -> dict[str, Any]:
    """Enumerate every image path that can reach the persistent predicate writer."""
    writer = BOT_STARTUP_PREDICATE_WRITER_ADDRESS
    pool_sites = find_aligned_word_sites(data, writer)
    if tuple(pool_sites) != BOT_STARTUP_PREDICATE_WRITER_POOL_SITES:
        raise FirmwarePackageError(
            "unexpected BOT predicate writer pool set: "
            + ", ".join(f"0x{site:08x}" for site in pool_sites)
        )

    branch_sites = find_pc_relative_branch_sites(data, writer)
    if branch_sites:
        raise FirmwarePackageError(
            f"BOT predicate writer is reached by {len(branch_sites)} direct branch sites"
        )

    declared = {
        address: name
        for name, address, _pool in BOT_STARTUP_PREDICATE_WRITER_LOAD_SITES
    }
    observed = {
        int(site["address"], 16): (pool_offset, site["register"])
        for pool_offset in BOT_STARTUP_PREDICATE_WRITER_POOL_SITES
        for site in find_pool_load_sites(data, pool_offset)
    }
    if set(observed) != set(declared):
        raise FirmwarePackageError(
            "unexpected BOT predicate writer pool load set: "
            + ", ".join(f"0x{address:08x}" for address in sorted(observed))
        )

    load_sites = _verify_writer_load_sites(data, observed)

    declared_calls = {
        address for _name, address, _pool, _argument in BOT_STARTUP_PREDICATE_CALL_SITES
    }
    resolved_calls = {int(site["call_address"], 16) for site in load_sites}
    if resolved_calls != declared_calls:
        raise FirmwarePackageError(
            "BOT predicate call sites do not match the reachable loads"
        )

    staging_calls = [
        site["id"]
        for site in load_sites
        if site["id"] in BOT_STARTUP_PREDICATE_STAGING_CALL_SITES
    ]
    other_calls = [
        site["id"]
        for site in load_sites
        if site["id"] not in BOT_STARTUP_PREDICATE_STAGING_CALL_SITES
    ]

    return {
        "writer_address": f"0x{writer:08x}",
        "literal_pool_sites": [f"0x{site:08x}" for site in pool_sites],
        "pc_relative_branch_site_count": 0,
        "pool_load_sites": load_sites,
        "usb_staging_call_sites": staging_calls,
        "other_call_sites": other_calls,
        "set_value_call_sites_outside_usb_staging": 0,
        "exhaustive_reference_set": True,
        "scope_boundary": (
            "The scan covers every naturally aligned image word that holds the writer "
            "address, every 32-bit pool load that resolves to those words, and every "
            "direct branch within SH-4 displacement reach. It does not cover an address "
            "computed at runtime from smaller immediates."
        ),
    }


def _verify_predicate_regions_and_literals(
    data: bytes,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    reviewed_regions = []
    for name, offset, size in BOT_STARTUP_PREDICATE_REGIONS:
        digest = hashlib.sha256(data[offset : offset + size]).hexdigest()
        expected = BOT_STARTUP_PREDICATE_HASHES[name]
        if digest != expected:
            raise FirmwarePackageError(
                f"unexpected BOT startup predicate region {name}: {digest}"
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
    for offset, expected in BOT_STARTUP_PREDICATE_LITERALS.items():
        actual = read_u32_at(data, offset, f"BOT predicate literal at 0x{offset:08x}")
        if actual != expected:
            raise FirmwarePackageError(
                f"unexpected BOT predicate literal at 0x{offset:08x}: 0x{actual:08x}"
            )
        verified_literals.append(
            {
                "file_offset": f"0x{offset:08x}",
                "value": f"0x{actual:08x}",
            }
        )

    verified_field_literals = []
    for field, offset, expected in BOT_STARTUP_PREDICATE_FIELD_LITERALS:
        actual = read_u16_at(data, offset, f"BOT predicate field at 0x{offset:08x}")
        if actual != expected:
            raise FirmwarePackageError(
                f"unexpected BOT predicate field literal at 0x{offset:08x}: 0x{actual:04x}"
            )
        verified_field_literals.append(
            {
                "id": field,
                "file_offset": f"0x{offset:08x}",
                "value": f"0x{actual:04x}",
            }
        )
    return reviewed_regions, verified_literals, verified_field_literals


def _verify_predicate_version_local_addresses(
    data: bytes,
) -> tuple[dict[str, str], str]:
    version_local_addresses: dict[str, str] = {}
    for name, offsets, allowed in BOT_STARTUP_PREDICATE_VERSION_LOCAL_GROUPS:
        values = {
            read_u32_at(data, offset, f"BOT predicate address at 0x{offset:08x}")
            for offset in offsets
        }
        if len(values) != 1:
            raise FirmwarePackageError(
                f"BOT predicate address group {name} is inconsistent: "
                f"{sorted(f'0x{value:08x}' for value in values)}"
            )
        value = values.pop()
        if value not in allowed:
            raise FirmwarePackageError(
                f"unexpected BOT predicate address for {name}: 0x{value:08x}"
            )
        version_local_addresses[name] = f"0x{value:08x}"

    signature_address = int(
        version_local_addresses["sram_system_block_signature_string"], 16
    )
    signature = read_ascii_at(
        data,
        signature_address,
        len(BOT_STARTUP_PREDICATE_SIGNATURE),
        "BOT SRAM system-block signature",
    )
    if signature != BOT_STARTUP_PREDICATE_SIGNATURE:
        raise FirmwarePackageError(
            f"unexpected BOT SRAM system-block signature: {signature}"
        )
    return version_local_addresses, signature


def _verify_predicate_stages_and_texts(
    data: bytes,
    family: str,
) -> tuple[dict[str, str], str, str, list[dict[str, Any]]]:
    console_texts = {}
    for name, (pool_offset, expected_text) in BOT_STARTUP_PREDICATE_TEXTS.items():
        pointer = read_u32_at(data, pool_offset, f"BOT predicate text {name}")
        text = read_c_string_at(data, pointer, f"BOT predicate text {name}")
        if text != expected_text:
            raise FirmwarePackageError(
                f"unexpected BOT predicate text {name}: {text!r}"
            )
        console_texts[name] = text

    family_token_pointer = read_u32_at(
        data,
        BOT_STARTUP_PREDICATE_FAMILY_TOKEN_SITE,
        "BOT staging family token",
    )
    family_token = read_c_string_at(
        data, family_token_pointer, "BOT staging family token"
    )
    if family_token != family:
        raise FirmwarePackageError(
            f"BOT staging family token {family_token} does not match directory family {family}"
        )
    stage_root_pointer = read_u32_at(
        data,
        BOT_STARTUP_PREDICATE_STAGE_ROOT_LITERAL,
        "BOT staging root path",
    )
    stage_root = read_c_string_at(data, stage_root_pointer, "BOT staging root path")
    if stage_root != f"{console_texts['device_root']}{family}":
        raise FirmwarePackageError(f"unexpected BOT staging root path: {stage_root}")

    stages = []
    for (
        name,
        descriptor_offset,
        directory_literal,
        label_literal,
        handler_literal,
        handler_address,
        component,
        label_text,
    ) in BOT_STARTUP_PREDICATE_STAGES:
        directory_pointer = read_u32_at(
            data, directory_literal, f"BOT staging directory {name}"
        )
        directory = read_c_string_at(
            data, directory_pointer, f"BOT staging directory {name}"
        )
        if directory != f"{stage_root}/{component}":
            raise FirmwarePackageError(
                f"unexpected BOT staging directory for {name}: {directory}"
            )
        label_pointer = read_u32_at(data, label_literal, f"BOT staging label {name}")
        label = read_c_string_at(data, label_pointer, f"BOT staging label {name}")
        if label != label_text:
            raise FirmwarePackageError(
                f"unexpected BOT staging label for {name}: {label!r}"
            )
        handler = read_u32_at(data, handler_literal, f"BOT staging handler {name}")
        if handler != handler_address:
            raise FirmwarePackageError(
                f"unexpected BOT staging handler for {name}: 0x{handler:08x}"
            )
        stages.append(
            {
                "id": name,
                "descriptor_offset": f"0x{descriptor_offset:02x}",
                "directory": directory,
                "handler_address": f"0x{handler:08x}",
                "console_label": label,
            }
        )
    return console_texts, family_token, stage_root, stages


def _verify_predicate_call_sites(data: bytes) -> list[dict[str, Any]]:
    call_sites = []
    for name, address, pool_offset, argument in BOT_STARTUP_PREDICATE_CALL_SITES:
        instruction = read_u16_at(
            data, address, f"BOT predicate call at 0x{address:08x}"
        )
        delay_slot = read_u16_at(
            data, address + 2, f"BOT predicate call argument at 0x{address:08x}"
        )
        if instruction != SH4_JSR_INDIRECT_R1:
            raise FirmwarePackageError(
                f"BOT predicate call site 0x{address:08x} is not an indirect call"
            )
        if delay_slot != SH4_MOVE_IMMEDIATE_R4_BASE | argument:
            raise FirmwarePackageError(
                f"unexpected BOT predicate call argument at 0x{address:08x}: "
                f"0x{delay_slot:04x}"
            )
        target = read_u32_at(data, pool_offset, f"BOT predicate call target {name}")
        if target != BOT_STARTUP_PREDICATE_WRITER_ADDRESS:
            raise FirmwarePackageError(
                f"BOT predicate call site {name} does not reach the writer: 0x{target:08x}"
            )
        call_sites.append(
            {
                "id": name,
                "address": f"0x{address:08x}",
                "pool_address": f"0x{pool_offset:08x}",
                "target_address": f"0x{target:08x}",
                "argument": argument,
            }
        )
    return call_sites


def parse_bot_startup_predicate(data: bytes, family: str) -> dict[str, Any]:
    region_end = max(
        offset + size for _name, offset, size in BOT_STARTUP_PREDICATE_REGIONS
    )
    literal_end = max(BOT_STARTUP_PREDICATE_LITERALS) + 4
    if len(data) < max(region_end, literal_end):
        raise FirmwarePackageError(
            "BOT input does not contain the startup predicate code"
        )

    reviewed_regions, verified_literals, verified_field_literals = (
        _verify_predicate_regions_and_literals(data)
    )
    version_local_addresses, signature = _verify_predicate_version_local_addresses(data)
    console_texts, family_token, stage_root, stages = (
        _verify_predicate_stages_and_texts(data, family)
    )
    call_sites = _verify_predicate_call_sites(data)
    writer_reachability = verify_startup_predicate_writer_reachability(data)

    return {
        "address_model": (
            "The reviewed first flash bank is mapped at zero, so its runtime addresses "
            "equal BOT file offsets."
        ),
        "reviewed_regions": reviewed_regions,
        "verified_literals": verified_literals,
        "verified_field_literals": verified_field_literals,
        "version_local_addresses": version_local_addresses,
        "sram_system_block": {
            "resource_id": 72,
            "requested_bytes": 224,
            "minimum_reported_bytes": 224,
            "initializer_address": "0x0001cd78",
            "binder_address": "0x0001d2a0",
            "registrar_address": "0x0001d1cc",
            "resource_probe_address": "0x00016320",
            "resource_request_address": "0x00016160",
            "ready_flag_address": "0x13c224d0",
            "signature": signature,
            "signature_bytes": len(signature),
            "startup_predicate_field": {"offset": "0x00cc", "width_bytes": 1},
            "run_mode_field": {
                "offset": "0x00d4",
                "width_bytes": 4,
                "accepted_values": [0, 1, 2, 3],
                "setter_address": "0x0001d046",
                "getter_address": "0x0001d09c",
                "getter_unavailable_result": 4,
            },
            "binder_rule": (
                "The binder requests resource 72, accepts a reported size of at least 224 "
                "bytes, restamps the signature through the initializer when the stored four "
                "bytes differ, marks the block ready, and then registers the backup regions."
            ),
        },
        "backup_region_table": {
            "registrar_address": "0x0001d1cc",
            "lookup_address": "0x0001d238",
            "table_address": "0x13c22464",
            "record_bytes": 12,
            "record_count": 9,
            "window_base": "0xa8001000",
            "window_limit": "0xa800107f",
            "window_bytes": 128,
            "address_rule": (
                "Record 0 receives the window base. Each following record receives the "
                "previous address plus its own size rounded down to four bytes, and the walk "
                "stops past the window limit."
            ),
        },
        "startup_predicate": {
            "field_offset": "0x00cc",
            "backup_region_key": 0,
            "reader_address": "0x0001d118",
            "reader_wrapper_address": "0x000317b4",
            "reader_wrapper_match_value": 1,
            "writer_address": f"0x{BOT_STARTUP_PREDICATE_WRITER_ADDRESS:08x}",
            "writer_rule": (
                "Request 1 stores 1 in the SRAM system-block byte and in the backup "
                "region-0 word. Every other request stores 0 in both."
            ),
            "call_sites": call_sites,
            "writer_reachability": writer_reachability,
            "established_by_reachable_bot_code": True,
        },
        "usb_loading": {
            "orchestrator_address": "0x00031e98",
            "component_loader_address": "0x00031bc4",
            "descriptor_bytes": 96,
            "descriptor_scanner_address": "0x000315ec",
            "family_root_handler_address": "0x00030ecc",
            "device_root": console_texts["device_root"],
            "family_token": family_token,
            "family_root": stage_root,
            "stages": stages,
            "predicate_commit_stages": ["skin", "bot"],
            "skin_status": {
                "setter_address": f"0x{BOT_SKIN_STATUS_SETTER:08x}",
                "getter_address": f"0x{BOT_SKIN_STATUS_GETTER:08x}",
                "committed_value": 1,
                "accepted_values": [0, 1],
            },
            "launch_condition": (
                "After staging, the orchestrator reports 1 and prints the launch text when "
                "the startup predicate reads 1 or the SKIN status field is nonzero. "
                "Otherwise it reports 0."
            ),
            "console_texts": console_texts,
        },
        "reset_path": {
            "address": "0x00032994",
            "predicate_argument": 0,
            "effect": "The reviewed reset path clears both predicate sources before it ends.",
        },
        "scope_boundary": (
            "This evidence comes from acquired European loader images. It establishes which "
            "BOT code writes the persistent startup predicate, and it does not establish the "
            "content of the target unit SRAM or the behavior of an X2J loader."
        ),
    }

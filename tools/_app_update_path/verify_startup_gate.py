"""Contract verifier for early boot-stage startup gate establishment."""

from __future__ import annotations

from typing import Any

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    read_u16,
    read_u32,
)

from .constants import (
    STARTUP_GATE_BOOT_MODE_CODE_ADDRESS,
    STARTUP_GATE_BOOT_MODE_DECODER_ADDRESS,
    STARTUP_GATE_BOOT_MODE_GETTER_ADDRESS,
    STARTUP_GATE_BOOT_MODE_GUARD_ADDRESS,
    STARTUP_GATE_BOOT_MODE_REGISTER_ADDRESS,
    STARTUP_GATE_BOOT_MODE_SELECTOR_ADDRESS,
    STARTUP_GATE_BOOT_MODE_SELECTOR_MASK,
    STARTUP_GATE_BOOT_MODE_SETTER_ADDRESS,
    STARTUP_GATE_BOOT_MODE_STATE_ADDRESS,
    STARTUP_GATE_DISPATCH_ADDRESS,
    STARTUP_GATE_NAMED_REGIONS,
    STARTUP_GATE_PREDICATE_ADDRESS,
    STARTUP_GATE_PREDICATE_CONSUMER_ADDRESS,
    STARTUP_GATE_PREDICATE_FIELD_OFFSET,
    STARTUP_GATE_PREDICATE_FIELD_OFFSET_ADDRESS,
    STARTUP_GATE_PREDICATE_SETTER_ADDRESS,
    STARTUP_GATE_REGION_GENERIC_GETTER_ADDRESS,
    STARTUP_GATE_REGION_GENERIC_SETTER_ADDRESS,
    STARTUP_GATE_REGION_ITEM_KEYS,
    STARTUP_GATE_REGION_LOOKUP_ADDRESS,
    STARTUP_GATE_REGION_MAPPER_ADDRESS,
    STARTUP_GATE_REGION_PREDICATE_KEY,
    STARTUP_GATE_REGION_RECORD_BYTES,
    STARTUP_GATE_REGION_RECORD_COUNT,
    STARTUP_GATE_REGION_REGISTRAR_ADDRESS,
    STARTUP_GATE_REGION_TABLE_ADDRESS,
    STARTUP_GATE_REGION_WINDOW_BASE_ADDRESS,
    STARTUP_GATE_REGION_WINDOW_LIMIT_ADDRESS,
    STARTUP_GATE_REQUIRED_BOOT_MODE,
    STARTUP_GATE_REQUIRED_PREDICATE_VALUE,
    STARTUP_GATE_REQUIRED_SYSTEM_MODE,
    STARTUP_GATE_RESOURCE_DIRECTORY_ADDRESS,
    STARTUP_GATE_SECONDARY_DISPATCHER_ADDRESS,
    STARTUP_GATE_SECONDARY_ENTRY_ADDRESS,
    STARTUP_GATE_SRAM_BASE_ALIAS_ADDRESS,
    STARTUP_GATE_SRAM_BINDER_ADDRESS,
    STARTUP_GATE_SRAM_PAYLOAD_ALIAS_ADDRESS,
    STARTUP_GATE_SRAM_READY_FLAG_ADDRESS,
    STARTUP_GATE_SRAM_REQUESTED_BYTES,
    STARTUP_GATE_SRAM_RESOURCE_ID,
    STARTUP_GATE_SRAM_SIGNATURE,
    STARTUP_GATE_SRAM_SIGNATURE_ADDRESS,
    STARTUP_GATE_SRAM_STATE_ADDRESS,
    STARTUP_GATE_SRAM_VALIDATOR_ADDRESS,
    STARTUP_GATE_SYSTEM_INIT_ADDRESS,
    STARTUP_GATE_SYSTEM_MODE_GETTER_ADDRESS,
    STARTUP_GATE_SYSTEM_MODE_LINK_MASK_ADDRESS,
    STARTUP_GATE_SYSTEM_MODE_LINK_MATCH_ADDRESS,
    STARTUP_GATE_SYSTEM_MODE_LINK_PROBE_ADDRESS,
    STARTUP_GATE_SYSTEM_MODE_RESOLVER_ADDRESS,
    STARTUP_GATE_SYSTEM_MODE_SENTINEL,
    STARTUP_GATE_SYSTEM_MODE_SETTER_ADDRESS,
    STARTUP_GATE_SYSTEM_MODE_STATE_ADDRESS,
)
from .primitives import (
    find_aligned_word_addresses,
    verify_unreferenced_entry,
)


def verify_startup_gate_establishment(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    """Recover how the three startup flash-stage entry conditions are established."""
    signature_offset = mapping.address_to_offset(
        STARTUP_GATE_SRAM_SIGNATURE_ADDRESS, len(STARTUP_GATE_SRAM_SIGNATURE)
    )
    signature = data[
        signature_offset : signature_offset + len(STARTUP_GATE_SRAM_SIGNATURE)
    ]
    if signature != STARTUP_GATE_SRAM_SIGNATURE:
        raise AppImageError(
            "unexpected SRAM system-block signature at "
            f"{hex32(STARTUP_GATE_SRAM_SIGNATURE_ADDRESS)}: {signature!r}"
        )

    probe_value = read_u32(
        data, mapping.address_to_offset(STARTUP_GATE_SYSTEM_MODE_LINK_PROBE_ADDRESS, 4)
    )
    probe_mask = read_u32(
        data, mapping.address_to_offset(STARTUP_GATE_SYSTEM_MODE_LINK_MASK_ADDRESS, 4)
    )
    probe_match = read_u32(
        data, mapping.address_to_offset(STARTUP_GATE_SYSTEM_MODE_LINK_MATCH_ADDRESS, 4)
    )
    if probe_value != STARTUP_GATE_SYSTEM_MODE_RESOLVER_ADDRESS:
        raise AppImageError(
            "system-mode link probe does not carry the resolver link address"
        )
    masked_probe = probe_value & probe_mask
    if masked_probe != probe_match:
        raise AppImageError(
            f"system-mode link probe {hex32(masked_probe)} does not select mode "
            f"{STARTUP_GATE_REQUIRED_SYSTEM_MODE}"
        )

    window_base = read_u32(
        data, mapping.address_to_offset(STARTUP_GATE_REGION_WINDOW_BASE_ADDRESS, 4)
    )
    window_limit = read_u32(
        data, mapping.address_to_offset(STARTUP_GATE_REGION_WINDOW_LIMIT_ADDRESS, 4)
    )
    if window_limit <= window_base:
        raise AppImageError("backup region window limit does not follow its base")

    field_offset = read_u16(
        data, mapping.address_to_offset(STARTUP_GATE_PREDICATE_FIELD_OFFSET_ADDRESS, 2)
    )
    if field_offset != STARTUP_GATE_PREDICATE_FIELD_OFFSET:
        raise AppImageError("unexpected SRAM predicate field offset")
    if field_offset >= STARTUP_GATE_SRAM_REQUESTED_BYTES:
        raise AppImageError("SRAM predicate field lies outside the requested block")

    boot_mode_pools = find_aligned_word_addresses(
        data, mapping, STARTUP_GATE_BOOT_MODE_STATE_ADDRESS
    )
    system_mode_pools = find_aligned_word_addresses(
        data, mapping, STARTUP_GATE_SYSTEM_MODE_STATE_ADDRESS
    )
    predicate_pools = find_aligned_word_addresses(
        data, mapping, STARTUP_GATE_PREDICATE_ADDRESS
    )
    window_pools = find_aligned_word_addresses(data, mapping, window_base)
    if len(predicate_pools) != 1:
        raise AppImageError(
            f"expected exactly one runtime-predicate reference, got {len(predicate_pools)}"
        )
    if len(window_pools) != 1:
        raise AppImageError(
            f"expected exactly one backup-window reference, got {len(window_pools)}"
        )

    unreferenced = [
        verify_unreferenced_entry(
            data, mapping, "boot_mode_setter", STARTUP_GATE_BOOT_MODE_SETTER_ADDRESS
        ),
        verify_unreferenced_entry(
            data,
            mapping,
            "boot_stage_predicate_setter",
            STARTUP_GATE_PREDICATE_SETTER_ADDRESS,
        ),
    ]

    return {
        "startup_call_order": [
            {
                "id": "secondary_callback_dispatcher",
                "address": hex32(STARTUP_GATE_SECONDARY_DISPATCHER_ADDRESS),
            },
            {
                "id": "secondary_app_entry",
                "address": hex32(STARTUP_GATE_SECONDARY_ENTRY_ADDRESS),
            },
            {"id": "system_init", "address": hex32(STARTUP_GATE_SYSTEM_INIT_ADDRESS)},
            {
                "id": "early_boot_stage_dispatch",
                "address": hex32(STARTUP_GATE_DISPATCH_ADDRESS),
            },
        ],
        "dispatch_gate_order": [
            {
                "id": "boot_mode",
                "required_value": STARTUP_GATE_REQUIRED_BOOT_MODE,
                "checked_by": hex32(STARTUP_GATE_DISPATCH_ADDRESS),
            },
            {
                "id": "system_execution_mode",
                "required_value": "nonzero",
                "checked_by": hex32(STARTUP_GATE_DISPATCH_ADDRESS),
            },
            {
                "id": "system_execution_mode",
                "required_value": STARTUP_GATE_REQUIRED_SYSTEM_MODE,
                "checked_by": hex32(STARTUP_GATE_PREDICATE_CONSUMER_ADDRESS),
            },
            {
                "id": "runtime_predicate",
                "required_value": STARTUP_GATE_REQUIRED_PREDICATE_VALUE,
                "checked_by": hex32(STARTUP_GATE_PREDICATE_CONSUMER_ADDRESS),
            },
        ],
        "boot_mode": {
            "decoder_address": hex32(STARTUP_GATE_BOOT_MODE_DECODER_ADDRESS),
            "getter_address": hex32(STARTUP_GATE_BOOT_MODE_GETTER_ADDRESS),
            "state_address": hex32(STARTUP_GATE_BOOT_MODE_STATE_ADDRESS),
            "one_shot_guard_address": hex32(STARTUP_GATE_BOOT_MODE_GUARD_ADDRESS),
            "selector_state_address": hex32(STARTUP_GATE_BOOT_MODE_SELECTOR_ADDRESS),
            "code_state_address": hex32(STARTUP_GATE_BOOT_MODE_CODE_ADDRESS),
            "source_register_address": hex32(STARTUP_GATE_BOOT_MODE_REGISTER_ADDRESS),
            "source_register_width_bits": 16,
            "selector_mask": f"0x{STARTUP_GATE_BOOT_MODE_SELECTOR_MASK:02x}",
            "selector_for_required_mode": "0x00",
            "required_register_bits_set": [3, 4, 5],
            "state_reference_addresses": [hex32(item) for item in boot_mode_pools],
            "decode_runs_once_per_start": True,
            "established_by_reachable_app_code": False,
            "establishment": (
                "System init decodes the external 16-bit register once, stores the mode, "
                "and clears its one-shot guard. The compiled setter that would overwrite "
                "the mode has no reference in the image."
            ),
        },
        "system_execution_mode": {
            "getter_address": hex32(STARTUP_GATE_SYSTEM_MODE_GETTER_ADDRESS),
            "resolver_address": hex32(STARTUP_GATE_SYSTEM_MODE_RESOLVER_ADDRESS),
            "setter_address": hex32(STARTUP_GATE_SYSTEM_MODE_SETTER_ADDRESS),
            "state_address": hex32(STARTUP_GATE_SYSTEM_MODE_STATE_ADDRESS),
            "state_reference_addresses": [hex32(item) for item in system_mode_pools],
            "stored_sentinel": STARTUP_GATE_SYSTEM_MODE_SENTINEL,
            "link_probe": {
                "probe_address": hex32(STARTUP_GATE_SYSTEM_MODE_LINK_PROBE_ADDRESS),
                "probe_value": hex32(probe_value),
                "mask": hex32(probe_mask),
                "match": hex32(probe_match),
                "masked_value": hex32(masked_probe),
                "selects_mode": STARTUP_GATE_REQUIRED_SYSTEM_MODE,
                "link_time_constant": True,
            },
            "established_by_reachable_app_code": True,
            "automatic_after_restart": True,
            "establishment": (
                "The getter resolves the stored sentinel once. The resolver compares its "
                "own link address against a fixed mask and match, so this image always "
                "selects execution mode 2."
            ),
        },
        "runtime_predicate": {
            "handler_address": hex32(STARTUP_GATE_PREDICATE_ADDRESS),
            "setter_address": hex32(STARTUP_GATE_PREDICATE_SETTER_ADDRESS),
            "reference_pool_addresses": [hex32(item) for item in predicate_pools],
            "sole_consumer_address": hex32(STARTUP_GATE_PREDICATE_CONSUMER_ADDRESS),
            "required_value": STARTUP_GATE_REQUIRED_PREDICATE_VALUE,
            "evaluation": (
                "The handler reports true when the SRAM system-block flag equals 1, and "
                "otherwise when the backup region-0 word equals 1."
            ),
            "sources": [
                {
                    "id": "sram_system_block_flag",
                    "state_pointer_address": hex32(STARTUP_GATE_SRAM_STATE_ADDRESS),
                    "field_offset": f"0x{field_offset:04x}",
                    "field_width_bytes": 1,
                    "required_value": STARTUP_GATE_REQUIRED_PREDICATE_VALUE,
                    "persistent_storage": "battery-backed SRAM system block",
                },
                {
                    "id": "backup_region_zero_word",
                    "lookup_address": hex32(STARTUP_GATE_REGION_LOOKUP_ADDRESS),
                    "region_key": STARTUP_GATE_REGION_PREDICATE_KEY,
                    "region_address": hex32(window_base),
                    "field_width_bytes": 4,
                    "required_value": STARTUP_GATE_REQUIRED_PREDICATE_VALUE,
                    "persistent_storage": "uncached backup region window",
                },
            ],
            "sram_system_block": {
                "resource_directory_address": hex32(
                    STARTUP_GATE_RESOURCE_DIRECTORY_ADDRESS
                ),
                "resource_id": STARTUP_GATE_SRAM_RESOURCE_ID,
                "requested_bytes": STARTUP_GATE_SRAM_REQUESTED_BYTES,
                "minimum_reported_bytes": STARTUP_GATE_SRAM_REQUESTED_BYTES,
                "signature_address": hex32(STARTUP_GATE_SRAM_SIGNATURE_ADDRESS),
                "signature": signature.decode("ascii"),
                "binder_address": hex32(STARTUP_GATE_SRAM_BINDER_ADDRESS),
                "validator_address": hex32(STARTUP_GATE_SRAM_VALIDATOR_ADDRESS),
                "base_alias_addresses": [
                    hex32(STARTUP_GATE_SRAM_BASE_ALIAS_ADDRESS),
                    hex32(STARTUP_GATE_SRAM_PAYLOAD_ALIAS_ADDRESS),
                ],
                "ready_flag_address": hex32(STARTUP_GATE_SRAM_READY_FLAG_ADDRESS),
                "resource_requesters": [
                    hex32(STARTUP_GATE_SRAM_BINDER_ADDRESS),
                    hex32(STARTUP_GATE_SRAM_VALIDATOR_ADDRESS),
                ],
            },
            "backup_region_table": {
                "registrar_address": hex32(STARTUP_GATE_REGION_REGISTRAR_ADDRESS),
                "lookup_address": hex32(STARTUP_GATE_REGION_LOOKUP_ADDRESS),
                "table_address": hex32(STARTUP_GATE_REGION_TABLE_ADDRESS),
                "record_bytes": STARTUP_GATE_REGION_RECORD_BYTES,
                "record_count": STARTUP_GATE_REGION_RECORD_COUNT,
                "window_base": hex32(window_base),
                "window_limit": hex32(window_limit),
                "window_bytes": window_limit - window_base + 1,
                "window_reference_addresses": [hex32(item) for item in window_pools],
                "address_rule": (
                    "Record 0 receives the window base. Each following record receives the "
                    "previous address plus its own size rounded down to four bytes, and the "
                    "walk stops past the window limit."
                ),
                "named_keys": [
                    {"key": key, "accessor_address": hex32(address), "name": name}
                    for key, address, name in STARTUP_GATE_NAMED_REGIONS
                ],
                "generic_accessors": {
                    "mapper_address": hex32(STARTUP_GATE_REGION_MAPPER_ADDRESS),
                    "setter_address": hex32(STARTUP_GATE_REGION_GENERIC_SETTER_ADDRESS),
                    "getter_address": hex32(STARTUP_GATE_REGION_GENERIC_GETTER_ADDRESS),
                    "item_to_key": [
                        {"item": f"0x{item:02x}", "key": key}
                        for item, key in STARTUP_GATE_REGION_ITEM_KEYS
                    ],
                    "rejects_predicate_key": True,
                },
            },
            "established_by_reachable_app_code": False,
            "domain_meaning": (
                "Both predicate sources are persistent locations outside the program image. "
                "The compiled routine that writes them normalizes a nonzero request to 1 "
                "and every other request to 0, and it has no reference in the image."
            ),
        },
        "unreferenced_state_writers": unreferenced,
        "restart_conclusion": (
            "A restarted APP establishes only execution mode 2 by itself. Boot mode comes "
            "from external register bits and the runtime predicate comes from two "
            "persistent locations that no reachable code in this image writes, so an "
            "ordinary package restart does not enter the startup flash stage on its own."
        ),
        "verification_boundary": (
            "Reference counting covers literal-pool words and the SH-4 bsr and bra "
            "displacement reach of the exact image. It does not cover a computed branch "
            "target, another program component, or the actual register and SRAM contents "
            "of the target unit."
        ),
    }

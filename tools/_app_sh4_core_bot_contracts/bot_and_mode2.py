"""BOT0001 integrity, ZZATTRIB.DAT exhaustion, and mode-2 PLD path-builder contracts."""

from __future__ import annotations

import struct
from typing import Any

from tools._app_sh4_core_bot_contracts.specs import (
    APP_BASE_ADDRESS,
    CANDIDATE_FAMILY_GETTER,
    EXPECTED_BOT_SHA256,
    EXPECTED_INSTALLED_FAMILY_SELECTORS,
    EXPECTED_ZZATTRIB_REFS,
    INSTALLED_FAMILY_GETTER,
    PLD_PATH_BUILDER_ADDRESS,
    PLD_PATH_JUMP_TABLE_ADDRESS,
    PLD_PATH_SELECTOR_COUNT,
    ZZATTRIB_STRING_ADDRESS,
    ZZATTRIB_STRING_TEXT,
    _find_aligned_u32,
    _read_cstr,
)
from tools.app_image import AddressMap, AppImageError, hex32, read_u16, read_u32


def _verify_bot_integrity(bot: bytes, bot_map: AddressMap) -> dict[str, Any]:
    expected_bot_literals = {
        "load_base_chunked": (0x000305D0, 0x08002000),
        "checksum_start": (0x00030614, 0x08002004),
        "bss_prm_tbl_top": (0x000302BC, 0x08002000),
        "bss_min_exclusive": (0x000302C0, 0x08001FFF),
        "bss_sdram_end": (0x000302C4, 0x14ADFFFF),
        "devsum_helper": (0x00030188, 0x0001C248),
        "checksum_verify_core": (0x0001C244, 0x0001C294),
        "handoff_mark_cmpl": (0x00027554, 0x00032E8C),
        "handoff_int_lock": (0x00027570, 0x000C5500),
        "handoff_read_entry": (0x0002757C, 0x00032980),
        "entry_p2_address": (0x00032990, 0xA8002004),
        "cmpl_magic": (0x00032EA8, 0x434D504C),
    }
    for label, (slot, expected) in expected_bot_literals.items():
        actual = read_u32(bot, bot_map.address_to_offset(slot, 4))
        if actual != expected:
            raise AppImageError(
                f"BOT0001 literal {label} at {hex32(slot)} expected {hex32(expected)}, got {hex32(actual)}"
            )

    zzattrib_hits = bot.count(b"ZZATTRIB")
    if zzattrib_hits != 0:
        raise AppImageError(
            f"unexpected ZZATTRIB occurrences in BOT0001: {zzattrib_hits}"
        )

    return {
        "bot_image_id": "x2e-bot-x2ed0001",
        "bot_sha256": EXPECTED_BOT_SHA256,
        "fallback_order": ["APP.BIN", "APP.TMP", "APP.BAK"],
        "fallback_selector": hex32(0x000323F0),
        "size_gate": {
            "function": hex32(0x00032144),
            "range": "[0x00000080, 0x03ffe080]",
        },
        "header_gate": {
            "function": hex32(0x00030444),
            "checks": [
                "*(0x08002000) == 0xffffffff",
                "*(0x08002004) in [0x08002000, 0x0bfe0000]",
                "*(0x08002008) == 0x00000000",
                "*(0x0800200c) == 0xffffffff",
            ],
        },
        "bss_bounds_gate": {
            "function": hex32(0x0003021C),
            "checks": [
                "text_start (0x08002010) >= 0x08002000",
                "text_end (0x08002014) <= data_start (0x08002018)",
                "data_end (0x0800201c) <= bss_start (0x08002020)",
                "bss_end (0x08002024) <= 0x14adffff (SDRAM_END)",
            ],
            "zeroed_range": "[bss_start + 4, bss_end)",
        },
        "checksum_gate": {
            "task_function": hex32(0x000300AC),
            "verify_function": hex32(0x0001C1BC),
            "sum_loop": hex32(0x0001C294),
            "algorithm": "32-bit LE end-around-carry sum over [0x08002004, end - 4) + trailing u32 == 0",
        },
        "launch_handoff": {
            "function": hex32(0x000274A8),
            "mark_cmpl": hex32(0x00032E8C),
            "read_entry_p2": hex32(0x00032980),
            "entry_source": "*(uint32_t *)0xa8002004 (= 0x08002500 on X2J92044)",
        },
        "cryptographic_signature_or_manifest": False,
        "zzattrib_occurrences_in_bot": zzattrib_hits,
    }


def _classify_pld_selector_family(
    app: bytes, mapping: AddressMap, selector: int
) -> str:
    disp = struct.unpack_from(
        "<h",
        app,
        mapping.address_to_offset(PLD_PATH_JUMP_TABLE_ADDRESS + selector * 2, 2),
    )[0]
    target = PLD_PATH_JUMP_TABLE_ADDRESS + disp
    for pc in range(target, target + 40, 2):
        word = read_u16(app, mapping.address_to_offset(pc, 2))
        if (word & 0xF000) == 0xD000:
            lit_addr = ((pc + 4) & ~3) + (word & 0xFF) * 4
            val = read_u32(app, mapping.address_to_offset(lit_addr, 4))
            if val == INSTALLED_FAMILY_GETTER:
                return "installed"
            if val == CANDIDATE_FAMILY_GETTER:
                return "candidate"
    return "no_family_prefix"


def _verify_zzattrib_and_mode2(app: bytes, mapping: AddressMap) -> dict[str, Any]:
    actual_str = _read_cstr(app, mapping, ZZATTRIB_STRING_ADDRESS)
    if actual_str != ZZATTRIB_STRING_TEXT:
        raise AppImageError(
            f"expected {ZZATTRIB_STRING_TEXT!r} at {hex32(ZZATTRIB_STRING_ADDRESS)}"
        )
    refs = tuple(_find_aligned_u32(app, APP_BASE_ADDRESS, ZZATTRIB_STRING_ADDRESS))
    if refs != EXPECTED_ZZATTRIB_REFS:
        raise AppImageError(
            f"ZZATTRIB.DAT literal refs mismatch: expected {[hex32(x) for x in EXPECTED_ZZATTRIB_REFS]}, "
            f"got {[hex32(x) for x in refs]}"
        )

    grouped: dict[str, list[int]] = {
        "installed": [],
        "candidate": [],
        "no_family_prefix": [],
    }
    splash_type_family: str | None = None
    for selector in range(PLD_PATH_SELECTOR_COUNT):
        found = _classify_pld_selector_family(app, mapping, selector)
        grouped[found].append(selector)
        if selector == 0x20:
            splash_type_family = found

    installed_selectors = grouped["installed"]
    candidate_selectors = grouped["candidate"]
    no_family_selectors = grouped["no_family_prefix"]

    if tuple(installed_selectors) != EXPECTED_INSTALLED_FAMILY_SELECTORS:
        raise AppImageError(
            f"unexpected installed-family selectors in 0x082dcd78: "
            f"{[hex(x) for x in installed_selectors]}"
        )
    if splash_type_family != "candidate":
        raise AppImageError(
            f"expected selector 0x20 to use candidate family, got {splash_type_family}"
        )

    return {
        "zzattrib_exhaustion": {
            "string_address": hex32(ZZATTRIB_STRING_ADDRESS),
            "string": ZZATTRIB_STRING_TEXT,
            "total_aligned_literal_refs_in_app": len(refs),
            "literal_ref_addresses": [hex32(x) for x in refs],
            "consumers": [
                {
                    "function": hex32(0x082D2740),
                    "literal": hex32(0x082D278C),
                    "role": "existence + size >= 8 probe",
                },
                {
                    "function": hex32(0x082D28EC),
                    "literal": hex32(0x082D2970),
                    "role": "reads ONLY *(uint16_t *)buf (bytes 0..1)",
                },
                {
                    "function": hex32(0x082D3D08),
                    "literal": hex32(0x082D3D54),
                    "role": "existence + size >= 8 probe",
                },
                {
                    "function": hex32(0x082D3E98),
                    "literal": hex32(0x082D3F1C),
                    "role": "checks size >= 8; passes constant (reads 0 payload bytes)",
                },
            ],
            "bytes_2_to_7_consumers_in_app": 0,
        },
        "mode_2_cross_family_tails": {
            "mkdir_prep_function": hex32(0x082DBA04),
            "mkdir_wrapper_function": hex32(0x082E13A0),
            "mkdir_wrapper_behavior": (
                "If storage mode (0x082c01c4()) == 4 (HDD), builds path and calls 0x082c4264; "
                "returns -1 on any non-zero error (including EEXIST) after logging "
                "'ERROR: can't create directory: %s '. Non-HDD mode delegates to 0x0844f634. "
                "Caller 0x082dba04 ignores all 4 return values (selectors 0x50, 0x0c, 0x0d, 0x0e)."
            ),
            "path_builder_function": hex32(PLD_PATH_BUILDER_ADDRESS),
            "total_selectors": PLD_PATH_SELECTOR_COUNT,
            "installed_family_selector_count": len(installed_selectors),
            "installed_family_selectors": [
                {"selector": f"0x{sel:02x}", "template": tpl}
                for sel, tpl in (
                    (0x52, "/{installed}/LANG"),
                    (0x53, "/{installed}/LANG_TMP"),
                    (0x55, "/{installed}/SKIN"),
                    (0x56, "/{installed}/SKIN_TMP"),
                )
            ],
            "candidate_family_selector_count": len(candidate_selectors),
            "no_family_prefix_selector_count": len(no_family_selectors),
            "cnf_ecu_splash_routing": {
                "cnftbl_selectors": ["0x0a", "0x10", "0x2d"],
                "cnftbl_family": "candidate (0x082de190 -> 0x0a683ad0)",
                "ecu_up_selectors": ["0x11..0x1d", "0x23..0x2c"],
                "ecu_up_family": "candidate (0x082de190 -> 0x0a683ad0)",
                "splash_type_selector_0x20_instruction": hex32(0x082DD472),
                "splash_type_selector_0x20_literal": hex32(0x082DD67C),
                "splash_type_selector_0x20_family": "candidate (0x082de190 -> 0x0a683ad0)",
            },
            "installed_family_transition_point": (
                "0x082ddf5c reads the 3-byte installed family directly from active NOR flash "
                "(0xa00110dc or 0xa01810dc), not HDD or SRAM. The installed family flips only "
                "when the mode-2 BOT stage flashes the candidate BOT into NOR flash, taking "
                "effect on the subsequent boot."
            ),
        },
    }

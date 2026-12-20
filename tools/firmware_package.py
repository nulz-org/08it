#!/usr/bin/env python3
"""Inventory exact 08IT program-disc images and compare them with owned X2J."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Iterable

if __package__:
    from .app_image import AppImageError, write_report
    from .app_update_path import (
        SCHEMA_VERSION as APP_UPDATE_SCHEMA_VERSION,
        APP_RELEASE_FILE_OFFSET,
        BOOT_FAMILY_OFFSET,
        BOOT_FAMILY_SIZE,
        DIRECTORY_COND1_OFFSET,
        DIRECTORY_COND1_SOURCE_OFFSET,
        DIRECTORY_SCAN_FILE_OFFSET,
        DIRECTORY_SCAN_SIZE,
        DIRECTORY_SUM_OFFSET,
        DIRECTORY_VER_TEXT_OFFSET,
        DIRECTORY_VER_TEXT_SOURCE_OFFSET,
        end_around_word_sum,
        language_versions_compatible,
        pld_container_observation,
        pld_trailing_checksum_observation,
        simulate_staged_file_transitions,
        trailing_checksum_observation,
    )
else:
    from app_image import AppImageError, write_report
    from app_update_path import (
        SCHEMA_VERSION as APP_UPDATE_SCHEMA_VERSION,
        APP_RELEASE_FILE_OFFSET,
        BOOT_FAMILY_OFFSET,
        BOOT_FAMILY_SIZE,
        DIRECTORY_COND1_OFFSET,
        DIRECTORY_COND1_SOURCE_OFFSET,
        DIRECTORY_SCAN_FILE_OFFSET,
        DIRECTORY_SCAN_SIZE,
        DIRECTORY_SUM_OFFSET,
        DIRECTORY_VER_TEXT_OFFSET,
        DIRECTORY_VER_TEXT_SOURCE_OFFSET,
        end_around_word_sum,
        language_versions_compatible,
        pld_container_observation,
        pld_trailing_checksum_observation,
        simulate_staged_file_transitions,
        trailing_checksum_observation,
    )


SCHEMA_VERSION = 18
ISO_BLOCK_SIZE = 2048
HASH_CHUNK_SIZE = 1024 * 1024
APP_RUNTIME_BASE = 0x08002000
EXPECTED_TOP_LEVEL = frozenset({"MMAIN001.DAT", "ZZPROG"})
EXPECTED_FAMILIES = ("X1E", "X2E", "X3E")
EXPECTED_FAMILY_ENTRIES = frozenset(
    {"APP", "BOT", "CNFTBL", "DSP", "ECU_UP", "LANG", "SKIN", "ZZATTRIB.DAT"}
)
APP_MARKERS = (
    "HDLMFD_Task",
    "HDLMFD_File",
    "SFUNCTIONNSM",
    "MFD_ID_SHEET_MFD_NISMO_MODE",
    "MFD_ID_BUTTON_FOOTER_MENU_BTN",
    "/USER/MFD/TIME",
    "/MFD/TLOG",
    "Select Language",
    "English (km)",
    "English (mile)",
)
MMAIN_FIELDS = (
    ("user", 0x000, 0x40),
    ("maker", 0x040, 0x40),
    ("system", 0x080, 0x20),
    ("format", 0x0A0, 0x40),
    ("data_version", 0x0E0, 0x40),
    ("parts", 0x120, 0x40),
)
APP_FAMILY_PATH_MAXIMUM_SUFFIX_BYTES = 255
APP_FAMILY_PATH_CATEGORY_PREFIXES = (
    ("device_staging", "/dev1/{family}"),
    ("optical_package", "/ZZPROG/{family}"),
    ("installed_runtime", "/{family}"),
)

APP_STARTUP_FLASH_RUNTIME_BASE = APP_RUNTIME_BASE
APP_STARTUP_FLASH_HANDLER_PATH_LITERAL_OFFSET = 0x120
APP_STARTUP_FLASH_HANDLER_SPLASH_LITERAL_OFFSET = 0x124
APP_STARTUP_FLASH_HANDLER_SCANNER_LITERAL_OFFSET = 0x11C
APP_STARTUP_FLASH_HANDLER_SPLASH_LOADER_LITERAL_OFFSET = 0x128
APP_STARTUP_FLASH_HANDLER_SYSTEM_MODE_LITERAL_OFFSET = 0x0FC
APP_STARTUP_FLASH_HANDLER_PREDICATE_LITERAL_OFFSET = 0x100
APP_STARTUP_FLASH_CALLER_HANDLER_LITERAL_OFFSET = 0x0E0
APP_STARTUP_FLASH_CALLER_BOOT_MODE_LITERAL_OFFSET = 0x0DC
APP_STARTUP_FLASH_SCANNER_MAXIMUM_LITERAL_OFFSET = 0x0FC
APP_STARTUP_FLASH_SCANNER_PAYLOAD_LITERAL_OFFSET = 0x100
APP_STARTUP_FLASH_MAXIMUM_BOOT_PAYLOAD_BYTES = 0x00400000
APP_STARTUP_FLASH_REGIONS = {
    "early_boot_stage_dispatch": (
        168,
        "3264cffee569f2a58be168d691bd1b62a4e6c6545c57ad52d02a499c68185660",
    ),
    "boot_payload_hdd_to_flash": (
        244,
        "691c6320ce9403add0da48a91285b5ec0e982c09084a1c64229c5e7f02cd1c50",
    ),
    "boot_staging_directory_scan": (
        222,
        "7f94b1b8e07744fdc14323f6c8145ded3c23022797e2553cbd703a6d859d3c95",
    ),
    "boot_stage_splash_loader": (
        180,
        "948e001c004a3f20b95dce3f18cd34579ec020beb784d4a1d5f9282f20636f70",
    ),
    "usb_named_boot_stage": (
        242,
        "cbbd072324786dca20992aa0589870439765e07f0b5853ddcfa64903aa635467",
    ),
}

X2E_IDENTITY_CONSUMER_CODE_HASHES = {
    "subsystem_state_version_1": (
        "30c7795e55569c89b910472d0f964874b3e5143af7aaac1d4efb538a398e5ca4"
    ),
    "subsystem_state_version_2": (
        "275c95080958ec77c530d8ab11e7836294dfb1105ff00aeb2dbb1ea39262cea1"
    ),
    "iap_accessory_version_prefix": (
        "4f53865a260fb578421e3441dc134b21eeffca66befe52c405623f9faa3fa728"
    ),
}
OWNED_X2J_IDENTITY_CONSUMER_REFERENCE = {
    "app_sha256": "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6",
    "consumers": {
        "subsystem_state_version_1": {
            "code_file_offset": 0x00B22BBC,
            "identifier_file_offset": 0x01A85F08,
        },
        "subsystem_state_version_2": {
            "code_file_offset": 0x00B45020,
            "identifier_file_offset": 0x01A95348,
        },
        "iap_accessory_version_prefix": {
            "code_file_offset": 0x010E8728,
            "identifier_file_offset": 0x01EAAF84,
        },
    },
}
OWNED_X2J_ADDITIONAL_IDENTITY_PROFILES = (
    {
        "id": "sram_layout_schema",
        "identifier_file_offset": 0x013A2ABC,
        "identifier_value": "X2J02-00SRAM",
        "consumed_size_bytes": 8,
        "code_file_offset": 0x00209190,
        "code_size_bytes": 310,
        "code_sha256": (
            "773c1f31eb9a793b3b0816bfcf1de7ae35bc02ee34b2af852f9981662ef3085b"
        ),
        "pointer_literal_offsets": (0x002092D8,),
        "semantic_class": "persistent_sram_layout_schema",
        "direct_observation": (
            "The consumer compares the first eight bytes against two stored SRAM "
            "version slots. A mismatch in bytes 0..5 selects the major reset route; "
            "a mismatch confined to bytes 6..7 selects the minor migration route. "
            "Both slots are rewritten with the eight-byte value."
        ),
        "compatibility_boundary": (
            "This tag governs persistent SRAM migration. It does not compare the APP "
            "family as a hardware or executable ABI selector."
        ),
    },
    {
        "id": "sram_directory_debug_label",
        "identifier_file_offset": 0x013A4074,
        "identifier_value": "X2J02-00",
        "consumed_size_bytes": 8,
        "code_file_offset": 0x0020D080,
        "code_size_bytes": 26,
        "code_sha256": (
            "041a7902a098e08eb6912c039c0403d7f0f35440648620853dc49ef637e321f6"
        ),
        "pointer_literal_offsets": (0x0020D0A4, 0x013A4080),
        "semantic_class": "sram_directory_debug_label",
        "direct_observation": (
            "The only direct code consumer passes the label address to the diagnostic "
            "formatter 'flash_t:%x dir_t:%x ver_t:%x'. The adjacent data word also "
            "points back to the label. No direct comparison or branch uses its bytes."
        ),
        "compatibility_boundary": (
            "The direct evidence binds this value to SRAM directory diagnostics, not "
            "to APP family acceptance or hardware selection."
        ),
    },
    {
        "id": "mum_system_area_release",
        "identifier_file_offset": 0x01E97F30,
        "identifier_value": "X2J92044",
        "consumed_size_bytes": 9,
        "code_file_offset": 0x01093730,
        "code_size_bytes": 852,
        "code_sha256": (
            "7445fb7f3cdfd13ab912ea289ecbbbfdec481c873b52c39282bd964e6047e974"
        ),
        "pointer_literal_offsets": (0x01093B0C,),
        "semantic_class": "mum_system_area_release_metadata",
        "direct_observation": (
            "The MUM database projection copies nine bytes into its workspace, formats "
            "the eight-character release, and then requests SYSTEM_AREA metadata."
        ),
        "compatibility_boundary": (
            "This is release metadata used by MUM reporting. The reviewed function does "
            "not compare it to select hardware or reject a foreign family."
        ),
    },
    {
        "id": "bluetooth_sram_record_schema",
        "identifier_file_offset": 0x01EF105C,
        "identifier_value": "X2J1",
        "consumed_size_bytes": 5,
        "code_file_offset": 0x011D351A,
        "code_size_bytes": 1194,
        "code_sha256": (
            "3f79837100e44d4869a8cfb9332ab1f1fa0aaebe56d4779c08a457e60f2e2c0a"
        ),
        "pointer_literal_offsets": (0x011D3730,),
        "semantic_class": "bluetooth_persistent_record_schema",
        "direct_observation": (
            "The Bluetooth SRAM loader compares the NUL-terminated tag with the loaded "
            "record header. A mismatch selects conversion from the legacy 0x5b-byte "
            "record layout into the current 0x77-byte layout."
        ),
        "compatibility_boundary": (
            "This tag selects Bluetooth persistent-record conversion. It is not an APP "
            "family acceptance or executable ABI check."
        ),
    },
    {
        "id": "bluetooth_gap_config_schema",
        "identifier_file_offset": 0x01EF2810,
        "identifier_value": "X2J1",
        "consumed_size_bytes": 4,
        "code_file_offset": 0x011D5458,
        "code_size_bytes": 716,
        "code_sha256": (
            "756df91be00040ae3942b215c657d5e81542c75229ba30204a345655c3215d47"
        ),
        "pointer_literal_offsets": (0x011D5674,),
        "semantic_class": "bluetooth_gap_persistent_config_schema",
        "direct_observation": (
            "Bluetooth GAP initialization compares four tag bytes with persistent "
            "configuration. A mismatch restores the X2J1 header and the four-byte "
            "default field '0010'."
        ),
        "compatibility_boundary": (
            "This tag repairs Bluetooth persistent configuration. It does not select "
            "the APP family, vehicle platform, or executable ABI."
        ),
    },
)
X2E_IDENTITY_REBASE_PROFILES = {
    "ec63f4eabb68559b68b0427edcd23f6100df901c5c0e74adeb37d48af63d7757": {
        "version": "X2ED2001",
        "identifier_offsets": (
            0x000000DC,
            0x00000120,
            0x00000160,
            0x000002EC,
            0x0188D000,
            0x018A3FB4,
            0x01B5416C,
        ),
        "runtime_consumers": (
            (
                "subsystem_state_version_1",
                0x008A6C2C,
                92,
                0x0188D000,
                (0x008A6C90,),
                8,
            ),
            (
                "subsystem_state_version_2",
                0x008D5040,
                108,
                0x018A3FB4,
                (0x008D50B8,),
                8,
            ),
            (
                "iap_accessory_version_prefix",
                0x00DE7174,
                44,
                0x01B5416C,
                (0x00DE7170, 0x00DE71A0),
                4,
            ),
        ),
    },
    "2caa3c1aedd3edafada004691e8563aaa5988dda7bdb0e56cfefd3bf75c289e5": {
        "version": "X2EC2001",
        "identifier_offsets": (
            0x000000DC,
            0x00000120,
            0x00000160,
            0x000002EC,
            0x01899314,
            0x018B0B58,
            0x01B6405C,
        ),
        "runtime_consumers": (
            (
                "subsystem_state_version_1",
                0x008ADCB4,
                92,
                0x01899314,
                (0x008ADD18,),
                8,
            ),
            (
                "subsystem_state_version_2",
                0x008DCF98,
                108,
                0x018B0B58,
                (0x008DD010,),
                8,
            ),
            (
                "iap_accessory_version_prefix",
                0x00DEEBF0,
                44,
                0x01B6405C,
                (0x00DEEBEC, 0x00DEEC1C),
                4,
            ),
        ),
    },
}

BOT_APPLICATION_RECOVERY_REGIONS = (
    ("component_selector", 0x00030EC0, 12),
    ("transactional_write", 0x00031F9C, 98),
    ("candidate_probe", 0x00032144, 74),
    ("bin_normalize", 0x000321A4, 210),
    ("bak_recovery", 0x000322A4, 114),
    ("tmp_recovery", 0x0003232C, 162),
    ("selection", 0x000323F0, 322),
    ("normalization_dispatch", 0x00032558, 86),
    ("select_entry", 0x0003279C, 64),
    ("normalize_entry", 0x0003292C, 58),
)
BOT_APPLICATION_RECOVERY_HASHES = {
    "component_selector": "c476e67730cceeb41b7754a188cfa745288205236d0f82b4db602763130b633d",
    "transactional_write": "8420aaaa7b5318470e751fa6022226cc616a077a28ab03b4548433e0f54dbf55",
    "candidate_probe": "becafac08ef6cad90328eafd747c926919cf8d7d5f8458d450aed04cfcdb0294",
    "bin_normalize": "7e37af7d32a22ba4bf5af09b2a036a734b3fc8a6979eb4784bfae1d940e71df2",
    "bak_recovery": "e7f5e69480a324bdf55bee51c5f9eb73572f68cc6e8a41ba5fd6a5bd740b75a1",
    "tmp_recovery": "f234a431f79dabcc91b964cdada960bfb61137180c19743672110f19f6e5c148",
    "selection": "fcb98bc4cd7672f779e0f90cee282a9f6ac9325c1d11e7cdd9548928f89cf430",
    "normalization_dispatch": "1e3ff5c45b518fa6144e67214738e5e7e713567238adf82541a8cc1eade7af2d",
    "select_entry": "a163c1ad2f9cb881d808f7cd80a7c73d3a5ad2b7886f4f6bb43c1aad66964ada",
    "normalize_entry": "9be2547c074f0288b4215766c5394f8ee8f709e07bab0d50c2aaee72d920eba0",
}
BOT_APPLICATION_RECOVERY_LITERALS = {
    0x00032000: 0x08002000,
    0x00032004: 0x000310E8,
    0x00032008: 0x00022DE4,
    0x00032284: 0x08002000,
    0x00032288: 0x0003201C,
    0x00032294: 0x00022DAC,
    0x00032298: 0x00031F9C,
    0x00032318: 0x00022DAC,
    0x00032328: 0x00031F9C,
    0x000323D0: 0x00022DAC,
    0x000323E0: 0x00022DE4,
    0x000323E4: 0x00031F9C,
    0x00032538: 0x00032144,
    0x0003254C: 0x000323F0,
    0x000325B4: 0x000321A4,
    0x000325B8: 0x000322A4,
    0x000325BC: 0x0003232C,
    0x000327E4: 0x00030EC0,
    0x000327EC: 0x000323F0,
    0x0003296C: 0x00030EC0,
    0x00032974: 0x00032558,
}
BOT_APPLICATION_PATH_TABLE_LITERALS = (0x000327E8, 0x00032970)

BOT_RESTART_HANDOFF_REGIONS = (
    ("restart_vector", 0x00000030, 0x94),
    ("loading_mode_marker_consumer", 0x0001DA28, 94),
    ("reset_wrapper_code", 0x000265F4, 64),
    ("reset_primitive", 0x00032B98, 122),
)
BOT_RESTART_HANDOFF_HASHES = {
    "restart_vector": (
        "f51ddcdf824d94f2272319a01632423d103767a3e48ac50e2fd97b45e81b30ad"
    ),
    "loading_mode_marker_consumer": (
        "0aaa8383a94519bcd8f76f74933b46f1acd7324ec3c0f0636e9542794dcc718c"
    ),
    "reset_wrapper_code": (
        "b0df39d674c7343dca926704165919b50c503f8a909ee7cfd8fdb4b2e69df2a0"
    ),
    "reset_primitive": (
        "00508d46737c39442aa7e075ad05f442d6f29e46e8badba15131f25d6233ddd9"
    ),
}
BOT_RESTART_HANDOFF_LITERALS = {
    0x00000064: 0x400000F0,
    0x000000A4: 0xA0010000,
    0x000000A8: 0xA0181000,
    0x000000AC: 0xA0180000,
    0x000000B0: 0x434D504C,
    0x000000B4: 0xE5011FF0,
    0x000000B8: 0xFF000000,
    0x000000BC: 0xA0000000,
    0x0001DA98: 0x000170B0,
    0x0001DA9C: 0x00017114,
    0x0001DAA4: 0xB5FFFF84,
    0x0001DAA8: 0x544F4F42,
    0x0001DAAC: 0x0001CE10,
    0x00026638: 0x00032B98,
    0x00032C14: 0xA0000000,
}

BOT_STARTUP_PREDICATE_REGIONS = (
    ("sram_system_block_initializer", 0x0001CD78, 60),
    ("sram_run_mode_setter", 0x0001D046, 66),
    ("sram_run_mode_getter", 0x0001D09C, 54),
    ("startup_predicate_reader", 0x0001D118, 66),
    ("startup_predicate_writer", 0x0001D164, 94),
    ("backup_region_registrar", 0x0001D1CC, 86),
    ("backup_region_lookup", 0x0001D238, 44),
    ("sram_system_block_binder", 0x0001D2A0, 132),
    ("predicate_reader_wrapper", 0x000317B4, 22),
    ("usb_component_loader", 0x00031BC4, 518),
    ("usb_loading_orchestrator", 0x00031E98, 166),
    ("predicate_clear_path", 0x00032994, 36),
)
BOT_STARTUP_PREDICATE_HASHES = {
    "sram_system_block_initializer": (
        "946ec1cd7bd96b59f73e273ab536c6b57f51ecf657c5ff5b511dcc37758fd0d3"
    ),
    "sram_run_mode_setter": (
        "7a4aacbdfcd5520d547b48d00bd4ec09e3c4d6dbd29d7542398e0ce6a70ea11c"
    ),
    "sram_run_mode_getter": (
        "adc3e3be10e97159bd3505fde054db790366220ced477fb579bec80ac71b629a"
    ),
    "startup_predicate_reader": (
        "afec1ce07d4a12440619f8f884e13c5e2946596a74b0611fa3bfd78cda7216ab"
    ),
    "startup_predicate_writer": (
        "414a000651340e1f52e77322cc14f114ec6d61a786f3328db5492a5790c488f3"
    ),
    "backup_region_registrar": (
        "91c29ff0cfbb05d6c9f5fa7d34c05b11046e885b76a9e39cc3d8a711147d4003"
    ),
    "backup_region_lookup": (
        "22f54b8860ca40f61886a72a200114453622c79256b642ac6dda219f39c0f2ed"
    ),
    "sram_system_block_binder": (
        "95a1b1345edae29f1db28d13dc57019c575449562c735c30afe37617e1b30b84"
    ),
    "predicate_reader_wrapper": (
        "e2833688e4292b862cd1b203ee7eb1632fa3c0eac509b4fa30fcb5fc0e36c3ec"
    ),
    "usb_component_loader": (
        "35d31c446ed0f8dd95335c29c54bec070f75915e8510d1eae4640491ebb47d57"
    ),
    "usb_loading_orchestrator": (
        "7c8330cc4ed1c3159f83a60fbc4349fdd5eaab70c2c59fd6689118e36382f5d6"
    ),
    "predicate_clear_path": (
        "ead3e705edd6a9dadcb03eb0a7fef22362cc59969cab8b615c48937ea0925816"
    ),
}
BOT_STARTUP_PREDICATE_LITERALS = {
    0x0001CDB4: 0x00016320,
    0x0001D090: 0x0001589C,
    0x0001D0D8: 0x0001589C,
    0x0001D15C: 0x0001D238,
    0x0001D1C4: 0x0001D238,
    0x0001D224: 0x13C22464,
    0x0001D228: 0xA8001000,
    0x0001D22C: 0x13C22468,
    0x0001D230: 0x13C2246C,
    0x0001D234: 0xA800107F,
    0x0001D264: 0x13C22468,
    0x0001D268: 0x13C22464,
    0x0001D32C: 0x00016160,
    0x0001D33C: 0x0001CD78,
    0x0001D340: 0x13C224D0,
    0x0001D344: 0x0001D1CC,
    0x000317CC: 0x0001D118,
    0x00031DD0: 0x00022DFC,
    0x00031DD4: 0x13C227AC,
    0x00031DE0: 0x00022ED4,
    0x00031E1C: 0x00030DEC,
    0x00031E20: 0x0001D164,
    0x00031F44: 0x000315EC,
    0x00031F48: 0x13C227AC,
    0x00031F50: 0x0001E114,
    0x00031F58: 0x00030ECC,
    0x00031F60: 0x00031BC4,
    0x00031F68: 0x000317B4,
    0x00031F6C: 0x00030E20,
    0x00031F70: 0x00031E4C,
    0x000329B8: 0x13C227AC,
    0x000329BC: 0x00015A6C,
    0x000329C0: 0x000303A4,
    0x000329C4: 0x0001D164,
}
BOT_STARTUP_PREDICATE_FIELD_LITERALS = (
    ("startup_predicate_field_offset", 0x0001D15A, 0x00CC),
    ("startup_predicate_field_offset", 0x0001D1C2, 0x00CC),
    ("run_mode_field_offset", 0x0001D088, 0x00D4),
    ("run_mode_field_offset", 0x0001D0D2, 0x00D4),
    ("sram_system_block_requested_bytes", 0x0001D324, 0x00E0),
    ("sram_system_block_minimum_bound", 0x0001D326, 0x00DF),
)
BOT_STARTUP_PREDICATE_VERSION_LOCAL_GROUPS = (
    (
        "sram_system_block_pointer",
        (0x0001CDC4, 0x0001D08C, 0x0001D0D4, 0x0001D160, 0x0001D1C8, 0x0001D328),
        (0x13D6BAB4, 0x13D6BAD4),
    ),
    ("sram_system_block_signature_string", (0x0001CDBC, 0x0001D338), (0x001124D0, 0x001125D0)),
    ("sram_system_block_base_alias", (0x0001CDB8, 0x0001D330), (0x13C5C64C, 0x13C5C66C)),
    ("sram_system_block_body_alias", (0x0001D334,), (0x13C8DD04, 0x13C8DD24)),
    ("sram_signature_stamp_helper", (0x0001CDC0,), (0x00106280, 0x00106380)),
    ("usb_stage_descriptor_clear", (0x00031F40,), (0x000DA3A0, 0x000DA4A0)),
    ("reset_path_terminal", (0x000329C8,), (0x13C2A7A8, 0x13C2A7B0)),
)
BOT_STARTUP_PREDICATE_STAGES = (
    (
        "app",
        0x00,
        0x00031DDC,
        0x00031DE4,
        0x00031DE8,
        0x0003195C,
        "APP",
        " application loading.\n",
    ),
    (
        "dsp",
        0x0C,
        0x00031DEC,
        0x00031DF0,
        0x00031DF4,
        0x00031994,
        "DSP",
        " dsp loading.\n",
    ),
    (
        "lang",
        0x18,
        0x00031DF8,
        0x00031DFC,
        0x00031E00,
        0x00031B24,
        "LANG",
        " lang loading.\n",
    ),
    (
        "ecu_up",
        0x3C,
        0x00031E04,
        0x00031E08,
        0x00031E0C,
        0x00031B64,
        "ECU_UP",
        " ecu loading.\n",
    ),
    (
        "skin",
        0x48,
        0x00031E10,
        0x00031E14,
        0x00031E18,
        0x00031B84,
        "SKIN",
        " skin loading.\n",
    ),
    (
        "cnftbl",
        0x54,
        0x00031E24,
        0x00031E28,
        0x00031E2C,
        0x00031BA4,
        "CNFTBL",
        " config tbl loading.\n",
    ),
    (
        "xtp",
        0x24,
        0x00031E30,
        0x00031E34,
        0x00031E38,
        0x00031978,
        "XTP",
        " xtp loading.\n",
    ),
    (
        "bot",
        0x30,
        0x00031E3C,
        0x00031E44,
        0x00031E48,
        0x00031B44,
        "BOT",
        " boot copy.\n",
    ),
)
BOT_STARTUP_PREDICATE_STAGE_ROOT_LITERAL = 0x00031DCC
BOT_STARTUP_PREDICATE_CALL_SITES = (
    ("skin_stage_commit", 0x00031D04, 0x00031E20, 1),
    ("boot_copy_commit", 0x00031DB8, 0x00031E20, 1),
    ("reset_path_clear", 0x000329A6, 0x000329C4, 0),
)
BOT_STARTUP_PREDICATE_WRITER_POOL_SITES = (0x00031E20, 0x000329C4)
BOT_STARTUP_PREDICATE_WRITER_LOAD_SITES = (
    ("skin_stage_commit", 0x00031D02, 0x00031E20),
    ("boot_copy_commit", 0x00031DB6, 0x00031E20),
    ("reset_path_clear", 0x000329A4, 0x000329C4),
)
BOT_STARTUP_PREDICATE_STAGING_CALL_SITES = ("skin_stage_commit", "boot_copy_commit")
BOT_STARTUP_PREDICATE_TEXTS = {
    "usb_loading_banner": (0x00031F4C, ">> USB loading!!\n"),
    "device_root": (0x00031F5C, "/dev1/"),
    "usb_loading_completed": (0x00031F64, "\nUSB loading is completed.\n\n"),
    "launching_boot_loader": (0x00031F74, "Now launching Boot loader.\n"),
    "please_wait": (0x00031F78, "Please wait a little.\n\n"),
    "usb_loading_error": (0x00031F7C, "\nUSB loading error.\n"),
    "sram_null_diagnostic": (0x0001D098, "SRAM addr is NULL\n"),
    "run_mode_invalid_diagnostic": (0x0001D094, "mode value is invalid(%d)\n"),
}
BOT_STARTUP_PREDICATE_FAMILY_TOKEN_SITE = 0x00031F54
BOT_STARTUP_PREDICATE_SIGNATURE = "v114"
BOT_STARTUP_PREDICATE_WRITER_ADDRESS = 0x0001D164
BOT_SKIN_STATUS_SETTER = 0x00030DEC
BOT_SKIN_STATUS_GETTER = 0x00030E20
SH4_JSR_INDIRECT_R1 = 0x410B
SH4_MOVE_IMMEDIATE_R4_BASE = 0xE400
SH4_BRA_OPCODE = 0xA000
SH4_BSR_OPCODE = 0xB000
SH4_PC_RELATIVE_DISPLACEMENT_BITS = 12
SH4_LOAD_POOL_BASE = 0xD000
SH4_LOAD_POOL_REACH_BYTES = 0x3FC
APP_TO_BOT_SHARED_PERSISTENCE_REGIONS = (
    ("boot_stage_runtime_predicate", "startup_predicate_reader"),
    ("boot_stage_predicate_setter", "startup_predicate_writer"),
    ("sram_region_table_registrar", "backup_region_registrar"),
    ("sram_region_lookup", "backup_region_lookup"),
    ("sram_system_block_binder", "sram_system_block_binder"),
)
APP_TO_BOT_SHARED_PERSISTENCE_DELTA = 0x082A0D14
BOT_BOOT_MODE_REGIONS = (
    ("system_initializer", 0x0001C2F4, 194),
    ("boot_mode_getter", 0x0001F37C, 14),
    ("boot_mode_setter", 0x0001F390, 16),
    ("boot_mode_decoder", 0x0001F3C0, 162),
    ("debug_run_message_command", 0x000291B8, 192),
    ("removable_source_selector", 0x000307D8, 286),
)
BOT_BOOT_MODE_HASHES = {
    "system_initializer": (
        "b70c7dc34cbad03e1a4e5bdd9810b14e5b916febf2f570c610c24915764f35e8"
    ),
    "boot_mode_getter": (
        "2b84fa981115a939630b289f4361a22a361b79725cb2c2d14959a4338ef20268"
    ),
    "boot_mode_setter": (
        "6a098c495264faf23ea88c2b290211628ff368f9ee4f385a96c3b76e8a2a84a6"
    ),
    "boot_mode_decoder": (
        "4063c5a9e7c2824a57f9aed14db3d280e2914f8ca2a55f3553e071b3a61dde38"
    ),
    "debug_run_message_command": (
        "2a76d914899dedb5e638dc24a54e1f6a0b29671c5ac35a04f53d8b58f66256d0"
    ),
    "removable_source_selector": (
        "ee1e2246fffb7be2ddf1752069e273c769ac89f14dcdaac9bdcbcbd4472aed0a"
    ),
}
BOT_BOOT_MODE_LITERALS = {
    0x0001C3B8: 0x0001F3C0,
    0x0001F38C: 0x13C2250C,
    0x0001F3A0: 0x13C2250C,
    0x0001F4A0: 0x13C2251C,
    0x0001F4A4: 0x13C22508,
    0x0001F4A8: 0xB80F0022,
    0x0001F4AC: 0x13C22509,
    0x0001F4B0: 0x13C2250C,
    0x0002932C: 0x00015A6C,
    0x00029360: 0x0001F390,
    0x0002939C: 0x00014BCC,
    0x000308F8: 0x0001F37C,
}
BOT_BOOT_MODE_SELECTOR_CASE_BASE = 0x0001F426
BOT_BOOT_MODE_SELECTOR_CASE_BYTES = 12
BOT_BOOT_MODE_SELECTOR_CODE_SLOT = 2
BOT_BOOT_MODE_SELECTOR_MODE_SLOT = 10
BOT_BOOT_MODE_SELECTOR_MAP = (
    (0x00, 1, 0x10),
    (0x08, 2, 0x11),
    (0x10, 3, 0x2A),
    (0x18, 4, 0x28),
    (0x20, 5, 0x18),
    (0x28, 6, 0x13),
    (0x30, 7, 0x2C),
    (0x38, 8, 0x28),
)
BOT_BOOT_MODE_SELECTOR_DEFAULT_SITES = (0x0001F488, 0x0001F48E)
BOT_BOOT_MODE_SELECTOR_MASK = 0x38
BOT_BOOT_MODE_REGISTER = 0xB80F0022
BOT_BOOT_MODE_STATE = 0x13C2250C
BOT_BOOT_MODE_GUARD = 0x13C2251C
BOT_BOOT_MODE_SELECTOR_STATE = 0x13C22508
BOT_BOOT_MODE_CODE_STATE = 0x13C22509
BOT_BOOT_MODE_CALL_SITES = (
    ("system_init_decode", 0x0001C2FC, 0x0001C3B8, 0x0001F3C0),
    ("debug_command_set", 0x00029282, 0x00029360, 0x0001F390),
)
BOT_BOOT_MODE_DEBUG_ARGUMENT_SITE = 0x00029280
BOT_BOOT_MODE_DEBUG_ARGUMENT_VALUE = 1
BOT_BOOT_MODE_DEBUG_ARGUMENT_MOVE_SITE = 0x00029286
BOT_BOOT_MODE_COMMAND_TABLE_SLOTS = (0x001125EC, 0x001126EC)
BOT_BOOT_MODE_COMMAND_TABLE_TEXT = "SYS Run dummy message(for boot)."
BOT_BOOT_MODE_COMMAND_HANDLER = 0x000291B8
BOT_BOOT_MODE_COMMAND_SELECTOR = 20
BOT_BOOT_MODE_COMMAND_TEXT_SITE = 0x0002935C
BOT_BOOT_MODE_COMMAND_TEXT = (
    "test bit normal set & Send[SYS_STA_RUN_NORMAL] -> Prog\n"
)
BOT_BOOT_MODE_REMOVABLE_SOURCE_SITE = 0x00030914
BOT_BOOT_MODE_DEVICE_SOURCE_SITE = 0x00030928
BOT_BOOT_MODE_REMOVABLE_TEST_SITE = 0x00030836
BOT_BOOT_MODE_REMOVABLE_TEST_MODE = 5
APP_BOOT_MODE_STATE_ADDRESSES = (0x09F74810, 0x09F74820, 0x09F7480C, 0x09F7480D)
APP_TO_BOT_SHARED_BOOT_MODE_REGIONS = (
    ("boot_mode_getter", "boot_mode_getter"),
    ("boot_mode_setter", "boot_mode_setter"),
    ("boot_mode_register_decoder", "boot_mode_decoder"),
)
APP_TO_BOT_SHARED_BOOT_MODE_DELTA = 0x082A0E48
APP_TO_BOT_SHARED_SYSTEM_INIT_REGIONS = (("system_init", "system_initializer"),)
APP_TO_BOT_SHARED_SYSTEM_INIT_DELTA = 0x082A0B58
SH4_MOVE_IMMEDIATE_R1_BASE = 0xE100
SH4_MOVE_IMMEDIATE_R10_BASE = 0xEA00
SH4_MOVE_R10_TO_R4 = 0x64A3
SH4_COMPARE_IMMEDIATE_R0_BASE = 0x8800
SH4_LOAD_POOL_R1_BASE = 0xD100


class FirmwarePackageError(ValueError):
    """Raised when an artifact does not satisfy the reviewed package contract."""


@dataclass(frozen=True)
class IsoEntry:
    path: str
    is_directory: bool
    extent_lba: int
    size_bytes: int
    flags: int

    @property
    def byte_offset(self) -> int:
        return self.extent_lba * ISO_BLOCK_SIZE


@dataclass(frozen=True)
class IsoAnalysis:
    report: dict[str, Any]
    files_by_path: dict[str, dict[str, Any]]


def hash_stream(stream: BinaryIO, size: int | None = None) -> tuple[str, str, int]:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    total = 0
    while size is None or total < size:
        request = HASH_CHUNK_SIZE if size is None else min(HASH_CHUNK_SIZE, size - total)
        if request == 0:
            break
        chunk = stream.read(request)
        if not chunk:
            break
        sha256.update(chunk)
        md5.update(chunk)
        total += len(chunk)
    if size is not None and total != size:
        raise FirmwarePackageError(f"short read: expected {size} bytes, received {total}")
    return sha256.hexdigest(), md5.hexdigest(), total


def hash_file(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            sha256, md5, size = hash_stream(stream)
    except OSError as error:
        raise FirmwarePackageError(f"cannot hash {path}: {error}") from error
    return {
        "path": path.name,
        "size_bytes": size,
        "sha256": sha256,
        "md5": md5,
    }


def read_both_endian_u16(data: bytes, offset: int, field: str) -> int:
    little = struct.unpack_from("<H", data, offset)[0]
    big = struct.unpack_from(">H", data, offset + 2)[0]
    if little != big:
        raise FirmwarePackageError(f"ISO both-endian mismatch for {field}")
    return little


def read_both_endian_u32(data: bytes, offset: int, field: str) -> int:
    little = struct.unpack_from("<I", data, offset)[0]
    big = struct.unpack_from(">I", data, offset + 4)[0]
    if little != big:
        raise FirmwarePackageError(f"ISO both-endian mismatch for {field}")
    return little


def fixed_ascii(data: bytes) -> str:
    return data.rstrip(b" \x00").decode("ascii")


class IsoImage:
    """Narrow read-only ISO 9660 reader for the byte-identifying inventory."""

    def __init__(self, path: Path):
        self.path = path
        try:
            self._size = path.stat().st_size
            self._stream = path.open("rb")
        except OSError as error:
            raise FirmwarePackageError(f"cannot open ISO {path}: {error}") from error
        self.descriptor_types: list[int] = []
        self.supplementary_escape_sequences: list[str] = []
        self.primary = self._read_descriptors()
        self.logical_block_size = read_both_endian_u16(
            self.primary, 128, "logical block size"
        )
        if self.logical_block_size != ISO_BLOCK_SIZE:
            raise FirmwarePackageError(
                f"unsupported ISO logical block size: {self.logical_block_size}"
            )
        self.volume_space_blocks = read_both_endian_u32(
            self.primary, 80, "volume space size"
        )
        self.declared_size_bytes = self.volume_space_blocks * self.logical_block_size
        if self.declared_size_bytes > self._size:
            raise FirmwarePackageError("ISO declared size exceeds the image size")
        self.trailing_size_bytes = self._size - self.declared_size_bytes
        self._stream.seek(self.declared_size_bytes)
        trailing = self._stream.read(self.trailing_size_bytes)
        if len(trailing) != self.trailing_size_bytes:
            raise FirmwarePackageError("cannot read ISO trailing bytes")
        self.trailing_sha256 = hashlib.sha256(trailing).hexdigest()
        self.trailing_all_zero = not any(trailing)
        self.system_id = fixed_ascii(self.primary[8:40])
        self.volume_id = fixed_ascii(self.primary[40:72])
        self.application_id = fixed_ascii(self.primary[574:702])
        self.entries = self._read_tree()

    def close(self) -> None:
        self._stream.close()

    def __enter__(self) -> "IsoImage":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _read_block(self, lba: int) -> bytes:
        self._stream.seek(lba * ISO_BLOCK_SIZE)
        data = self._stream.read(ISO_BLOCK_SIZE)
        if len(data) != ISO_BLOCK_SIZE:
            raise FirmwarePackageError(f"short ISO block at LBA {lba}")
        return data

    def _read_descriptors(self) -> bytes:
        primary: bytes | None = None
        for lba in range(16, 80):
            descriptor = self._read_block(lba)
            if descriptor[1:6] != b"CD001" or descriptor[6] != 1:
                raise FirmwarePackageError(f"invalid ISO descriptor at LBA {lba}")
            descriptor_type = descriptor[0]
            self.descriptor_types.append(descriptor_type)
            if descriptor_type == 1:
                if primary is not None:
                    raise FirmwarePackageError("multiple ISO primary volume descriptors")
                primary = descriptor
            elif descriptor_type == 2:
                escape = descriptor[88:91]
                self.supplementary_escape_sequences.append(escape.decode("ascii", "replace"))
            elif descriptor_type == 255:
                break
        else:
            raise FirmwarePackageError("ISO descriptor terminator not found")
        if primary is None:
            raise FirmwarePackageError("ISO primary volume descriptor not found")
        return primary

    def _parse_record(self, record: bytes, parent: str) -> IsoEntry | None:
        if len(record) < 34 or record[0] != len(record):
            raise FirmwarePackageError(f"invalid ISO directory record under {parent or '/'}")
        extent_lba = read_both_endian_u32(record, 2, "directory extent")
        size_bytes = read_both_endian_u32(record, 10, "directory data length")
        flags = record[25]
        if flags & 0x80:
            raise FirmwarePackageError("multi-extent ISO files are not supported")
        name_size = record[32]
        if 33 + name_size > len(record):
            raise FirmwarePackageError("truncated ISO directory identifier")
        raw_name = record[33 : 33 + name_size]
        if raw_name in (b"\x00", b"\x01"):
            return None
        try:
            name = raw_name.decode("ascii")
        except UnicodeDecodeError as error:
            raise FirmwarePackageError("non-ASCII primary ISO identifier") from error
        name = re.sub(r";[0-9]+$", "", name).rstrip(".")
        path = f"{parent}/{name}" if parent else name
        end = extent_lba * self.logical_block_size + size_bytes
        if end > self._size:
            raise FirmwarePackageError(f"ISO entry extends beyond image: {path}")
        return IsoEntry(path, bool(flags & 0x02), extent_lba, size_bytes, flags)

    def _read_extent(self, entry: IsoEntry) -> bytes:
        self._stream.seek(entry.extent_lba * self.logical_block_size)
        data = self._stream.read(entry.size_bytes)
        if len(data) != entry.size_bytes:
            raise FirmwarePackageError(f"short ISO extent for {entry.path}")
        return data

    def _read_tree(self) -> list[IsoEntry]:
        root_length = self.primary[156]
        root = self._parse_record(self.primary[156 : 156 + root_length], "")
        if root is not None:
            raise FirmwarePackageError("unexpected named ISO root record")
        root_record = self.primary[156 : 156 + root_length]
        root_entry = IsoEntry(
            "",
            True,
            read_both_endian_u32(root_record, 2, "root extent"),
            read_both_endian_u32(root_record, 10, "root data length"),
            root_record[25],
        )
        entries: dict[str, IsoEntry] = {}
        visited_directories: set[tuple[int, int]] = set()

        def walk(directory: IsoEntry) -> None:
            key = (directory.extent_lba, directory.size_bytes)
            if key in visited_directories:
                return
            visited_directories.add(key)
            data = self._read_extent(directory)
            offset = 0
            while offset < len(data):
                record_size = data[offset]
                if record_size == 0:
                    offset = ((offset // self.logical_block_size) + 1) * self.logical_block_size
                    continue
                end = offset + record_size
                if end > len(data):
                    raise FirmwarePackageError(
                        f"directory record crosses extent boundary under {directory.path or '/'}"
                    )
                entry = self._parse_record(data[offset:end], directory.path)
                offset = end
                if entry is None:
                    continue
                key_path = entry.path.casefold()
                if key_path in entries:
                    raise FirmwarePackageError(f"duplicate ISO path: {entry.path}")
                entries[key_path] = entry
                if entry.is_directory:
                    walk(entry)

        walk(root_entry)
        return sorted(entries.values(), key=lambda item: item.path.casefold())

    def read_file(self, entry: IsoEntry) -> bytes:
        if entry.is_directory:
            raise FirmwarePackageError(f"cannot read directory as a file: {entry.path}")
        return self._read_extent(entry)

    def hash_entry(self, entry: IsoEntry) -> dict[str, Any]:
        if entry.is_directory:
            raise FirmwarePackageError(f"cannot hash directory as a file: {entry.path}")
        self._stream.seek(entry.extent_lba * self.logical_block_size)
        sha256, _md5, size = hash_stream(self._stream, entry.size_bytes)
        return {
            "path": entry.path,
            "class": classify_iso_file(entry.path),
            "extent_lba": entry.extent_lba,
            "byte_offset": entry.byte_offset,
            "size_bytes": size,
            "sha256": sha256,
        }


def classify_iso_file(path: str) -> str:
    if path == "MMAIN001.DAT":
        return "disc_metadata"
    parts = path.split("/")
    if len(parts) < 3 or parts[0] != "ZZPROG":
        raise FirmwarePackageError(f"unclassified ISO path: {path}")
    component = parts[2]
    if component == "APP":
        return "application"
    if component == "BOT":
        return "boot_program"
    if component == "DSP":
        return "dsp_program"
    if component == "ECU_UP":
        return "ecu_program"
    if component == "LANG":
        return "language_metadata" if parts[-1] == "LANGVER.DAT" else "language_resource"
    if component == "SKIN":
        return "display_resource"
    if component == "ZZATTRIB.DAT":
        return "package_metadata"
    if component == "CNFTBL":
        return "configuration"
    raise FirmwarePackageError(f"unclassified ISO component: {path}")


def decode_utf16be_field(data: bytes, offset: int, size: int) -> str:
    if offset + size > len(data) or size % 2:
        raise FirmwarePackageError("invalid MMAIN fixed-field boundary")
    output = bytearray()
    for index in range(offset, offset + size, 2):
        pair = data[index : index + 2]
        if pair in (b"\x00\x00", b"\xff\xff"):
            break
        if pair[0] != 0:
            raise FirmwarePackageError(f"unexpected MMAIN high byte at 0x{index:03x}")
        output.append(pair[1])
    try:
        return output.decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError("non-ASCII MMAIN field") from error


def parse_mmain(data: bytes) -> dict[str, Any]:
    if len(data) != 4096:
        raise FirmwarePackageError(f"unexpected MMAIN001.DAT size: {len(data)}")
    fields = {
        name: decode_utf16be_field(data, offset, size)
        for name, offset, size in MMAIN_FIELDS
    }
    flags = struct.unpack_from("<H", data, 0x160)[0]
    fields.update(
        {
            "disc_mode": (flags & 0xE000) >> 13,
            "address_type": (flags >> 10) & 0x7,
            "disc_version": decode_utf16be_field(data, 0x162, 0x20),
            "raw_volume_data_address": data[0x180:0x18A].hex(),
        }
    )
    fields["compiled_user_validator_accepts"] = fields["user"] == "XANAVI"
    return fields


def read_ascii_at(data: bytes, offset: int, size: int, field: str) -> str:
    if offset + size > len(data):
        raise FirmwarePackageError(f"{field} is outside its input")
    raw = data[offset : offset + size].split(b"\x00", 1)[0]
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError(f"{field} is not ASCII") from error


def read_u32_at(data: bytes, offset: int, field: str) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise FirmwarePackageError(f"{field} is outside its input")
    return struct.unpack_from("<I", data, offset)[0]


def read_u16_at(data: bytes, offset: int, field: str) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise FirmwarePackageError(f"{field} is outside its input")
    return struct.unpack_from("<H", data, offset)[0]


def read_c_string_at(data: bytes, offset: int, field: str, limit: int = 96) -> str:
    if offset < 0 or offset >= len(data):
        raise FirmwarePackageError(f"{field} pointer is outside its input")
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        raise FirmwarePackageError(f"{field} is not NUL terminated within {limit} bytes")
    try:
        return data[offset:end].decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError(f"{field} is not ASCII") from error


def parse_bot_application_recovery(data: bytes, family: str) -> dict[str, Any]:
    minimum_size = max(
        offset + size for _name, offset, size in BOT_APPLICATION_RECOVERY_REGIONS
    )
    if len(data) < minimum_size:
        raise FirmwarePackageError("BOT input does not contain the application recovery code")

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
                "sequence": ["write loaded APP to temporary", "rename temporary to destination"],
            },
        },
        "scope_boundary": (
            "The acquired BOT selector uses the APP record. The adjacent XTP record is not "
            "selected by the reviewed constant-zero component selector, and this code does "
            "not establish DSP recovery."
        ),
    }


def parse_bot_restart_handoff(data: bytes) -> dict[str, Any]:
    minimum_size = max(
        offset + size for _name, offset, size in BOT_RESTART_HANDOFF_REGIONS
    )
    minimum_size = max(minimum_size, max(BOT_RESTART_HANDOFF_LITERALS) + 4)
    if len(data) < minimum_size:
        raise FirmwarePackageError("BOT input does not contain the restart handoff code")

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


def parse_bot_startup_predicate(data: bytes, family: str) -> dict[str, Any]:
    minimum_size = max(
        max(offset + size for _name, offset, size in BOT_STARTUP_PREDICATE_REGIONS),
        max(BOT_STARTUP_PREDICATE_LITERALS) + 4,
    )
    if len(data) < minimum_size:
        raise FirmwarePackageError(
            "BOT input does not contain the startup predicate code"
        )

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

    call_sites = []
    for name, address, pool_offset, argument in BOT_STARTUP_PREDICATE_CALL_SITES:
        instruction = read_u16_at(data, address, f"BOT predicate call at 0x{address:08x}")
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
    observed = {}
    for pool_offset in BOT_STARTUP_PREDICATE_WRITER_POOL_SITES:
        for site in find_pool_load_sites(data, pool_offset):
            observed[int(site["address"], 16)] = (pool_offset, site["register"])
    if set(observed) != set(declared):
        raise FirmwarePackageError(
            "unexpected BOT predicate writer pool load set: "
            + ", ".join(f"0x{address:08x}" for address in sorted(observed))
        )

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


def parse_bot_boot_mode(data: bytes, family: str) -> dict[str, Any]:
    minimum_size = max(
        max(offset + size for _name, offset, size in BOT_BOOT_MODE_REGIONS),
        max(BOT_BOOT_MODE_LITERALS) + 4,
        max(BOT_BOOT_MODE_COMMAND_TABLE_SLOTS) + 8,
    )
    if len(data) < minimum_size:
        raise FirmwarePackageError("BOT input does not contain the boot-mode code")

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

    selector_map = []
    for index, (selector, mode, code) in enumerate(BOT_BOOT_MODE_SELECTOR_MAP):
        case = BOT_BOOT_MODE_SELECTOR_CASE_BASE + index * BOT_BOOT_MODE_SELECTOR_CASE_BYTES
        code_site = case + BOT_BOOT_MODE_SELECTOR_CODE_SLOT
        mode_site = case + BOT_BOOT_MODE_SELECTOR_MODE_SLOT
        code_move = read_u16_at(data, code_site, f"BOT boot-mode code at 0x{code_site:08x}")
        mode_move = read_u16_at(data, mode_site, f"BOT boot-mode value at 0x{mode_site:08x}")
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

    for name, address, pool_offset, target in BOT_BOOT_MODE_CALL_SITES:
        verify_indirect_call_through_pool(
            data, address, pool_offset, target, f"BOT boot-mode call {name}"
        )
    argument_move = read_u16_at(
        data, BOT_BOOT_MODE_DEBUG_ARGUMENT_SITE, "BOT boot-mode debug argument"
    )
    if argument_move != SH4_MOVE_IMMEDIATE_R10_BASE | BOT_BOOT_MODE_DEBUG_ARGUMENT_VALUE:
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
    if removable_test != SH4_COMPARE_IMMEDIATE_R0_BASE | BOT_BOOT_MODE_REMOVABLE_TEST_MODE:
        raise FirmwarePackageError(
            f"unexpected BOT removable source test: 0x{removable_test:04x}"
        )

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
        "runtime_address": (
            f"0x{APP_STARTUP_FLASH_RUNTIME_BASE + file_offset:08x}"
        ),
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

    path_offsets = {
        role: offsets[0] for role, offsets in path_occurrences.items()
    }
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
        path_pointer_offsets["boot"]
        - APP_STARTUP_FLASH_HANDLER_PATH_LITERAL_OFFSET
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
    if read_u32_at(
        data,
        caller_offset + APP_STARTUP_FLASH_CALLER_HANDLER_LITERAL_OFFSET,
        "APP startup flash caller handler literal",
    ) != handler_address:
        raise FirmwarePackageError("APP startup flash caller does not target its handler")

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


def normalize_family_path(value: str, family: str) -> str:
    for _category, template in APP_FAMILY_PATH_CATEGORY_PREFIXES:
        prefix = template.format(family=family)
        if value == prefix or value.startswith(f"{prefix}/"):
            normalized_prefix = template.format(family="{family}")
            return f"{normalized_prefix}{value[len(prefix):]}"
    raise FirmwarePackageError(f"path does not belong to family {family}: {value}")


def app_family_path_inventory(data: bytes, family: str) -> dict[str, Any]:
    if re.fullmatch(r"[A-Z0-9]{3}", family) is None:
        raise FirmwarePackageError(f"invalid APP family for path inventory: {family}")
    encoded_family = re.escape(family.encode("ascii"))
    pattern = re.compile(
        rb"/(?:(?:dev1|ZZPROG)/)?"
        + encoded_family
        + rb"(?:/[ -~]{0,"
        + str(APP_FAMILY_PATH_MAXIMUM_SUFFIX_BYTES).encode("ascii")
        + rb"})?\x00"
    )
    grouped: dict[str, list[int]] = {}
    for match in pattern.finditer(data):
        value = match.group()[:-1].decode("ascii")
        grouped.setdefault(value, []).append(match.start())

    records = []
    occurrence_category_counts: dict[str, int] = {}
    unique_category_counts: dict[str, int] = {}
    component_roots: set[str] = set()
    normalized_values: list[str] = []
    for value, offsets in sorted(grouped.items()):
        category = next(
            category
            for category, template in APP_FAMILY_PATH_CATEGORY_PREFIXES
            if value == template.format(family=family)
            or value.startswith(f"{template.format(family=family)}/")
        )
        prefix = next(
            template.format(family=family)
            for candidate, template in APP_FAMILY_PATH_CATEGORY_PREFIXES
            if candidate == category
        )
        remainder = value[len(prefix) :].lstrip("/")
        if remainder:
            component_roots.add(remainder.split("/", 1)[0])
        normalized = normalize_family_path(value, family)
        normalized_values.append(normalized)
        occurrence_category_counts[category] = (
            occurrence_category_counts.get(category, 0) + len(offsets)
        )
        unique_category_counts[category] = unique_category_counts.get(category, 0) + 1
        records.append(
            {
                "value": value,
                "normalized_value": normalized,
                "category": category,
                "occurrence_count": len(offsets),
                "file_offsets": [f"0x{offset:08x}" for offset in offsets],
            }
        )

    normalized_serialization = "\n".join(sorted(normalized_values)).encode("ascii")
    return {
        "family": family,
        "occurrence_count": sum(len(offsets) for offsets in grouped.values()),
        "unique_path_count": len(grouped),
        "occurrence_category_counts": dict(sorted(occurrence_category_counts.items())),
        "unique_category_counts": dict(sorted(unique_category_counts.items())),
        "component_roots": sorted(component_roots),
        "normalized_unique_path_set_sha256": hashlib.sha256(
            normalized_serialization
        ).hexdigest(),
        "unique_paths": records,
    }


def printable_token_context(data: bytes, offset: int, size: int) -> str | None:
    if offset < 0 or offset + size > len(data):
        raise FirmwarePackageError("family token offset is outside APP input")
    left = offset
    while left > 0 and offset - left < 512 and 0x20 <= data[left - 1] <= 0x7E:
        left -= 1
    right = offset + size
    while right < len(data) and right - (offset + size) < 512 and 0x20 <= data[right] <= 0x7E:
        right += 1
    if left == offset and right == offset + size:
        return None
    try:
        return data[left:right].decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError("family token context is not ASCII") from error


def app_family_token_inventory(data: bytes, family: str) -> dict[str, Any]:
    if re.fullmatch(r"[A-Z0-9]{3}", family) is None:
        raise FirmwarePackageError(f"invalid APP family for token inventory: {family}")
    token = family.encode("ascii")
    path_inventory = app_family_path_inventory(data, family)
    path_token_offsets = {
        int(file_offset, 16) + record["value"].index(family)
        for record in path_inventory["unique_paths"]
        for file_offset in record["file_offsets"]
    }
    offsets = []
    cursor = 0
    while True:
        offset = data.find(token, cursor)
        if offset < 0:
            break
        offsets.append(offset)
        cursor = offset + 1

    records = []
    category_counts: dict[str, int] = {}
    for offset in offsets:
        context = printable_token_context(data, offset, len(token))
        if offset == 0x110:
            category = "header_family"
        elif offset in path_token_offsets:
            category = "family_bound_posix_path"
        elif context is not None and context.startswith(f"{family}\\"):
            category = "family_bound_backslash_path"
        elif context is None and data[offset : offset + 4] == token + b"\x00":
            category = "bare_family"
        elif context == family:
            category = "bare_family"
        elif context is not None and "/SI/08/" in context:
            category = "source_or_diagnostic_path"
        elif context is not None and len(context) <= 64 and re.fullmatch(
            rf"[0-9A-Z._-]*{re.escape(family)}[0-9A-Z._-]*",
            context,
        ):
            category = "identifier"
        elif context is None:
            category = "binary_or_unresolved"
        else:
            category = "unresolved_printable"
        category_counts[category] = category_counts.get(category, 0) + 1
        records.append(
            {
                "file_offset": f"0x{offset:08x}",
                "category": category,
                "context": context,
            }
        )
    return {
        "family": family,
        "occurrence_count": len(records),
        "category_counts": dict(sorted(category_counts.items())),
        "records": records,
    }


def verify_x2e_identity_rebase_contract(
    data: bytes,
    inventory: dict[str, Any],
) -> dict[str, Any] | None:
    digest = hashlib.sha256(data).hexdigest()
    profile = X2E_IDENTITY_REBASE_PROFILES.get(digest)
    if profile is None:
        return None
    identifier_records = [
        record for record in inventory["records"] if record["category"] == "identifier"
    ]
    identifier_offsets = tuple(
        int(record["file_offset"], 16) for record in identifier_records
    )
    if identifier_offsets != profile["identifier_offsets"]:
        raise FirmwarePackageError("exact X2E APP identity offsets do not match profile")
    if identifier_records[0]["context"] != profile["version"]:
        raise FirmwarePackageError("exact X2E APP identity version does not match profile")

    header_roles = {
        0x000000DC: "header_version_a_and_self_version_publisher",
        0x00000120: "header_build_identifier",
        0x00000160: "header_version_b_and_loader_release",
        0x000002EC: "header_composite_identifier",
    }
    header_records = []
    for record in identifier_records[:4]:
        offset = int(record["file_offset"], 16)
        if offset not in header_roles:
            raise FirmwarePackageError("unexpected exact X2E APP header identity offset")
        header_records.append({"role": header_roles[offset], **record})

    consumer_records = []
    for (
        identifier,
        code_offset,
        code_size,
        string_offset,
        pointer_offsets,
        copy_size,
    ) in profile["runtime_consumers"]:
        code = data[code_offset : code_offset + code_size]
        expected_code_sha256 = X2E_IDENTITY_CONSUMER_CODE_HASHES[identifier]
        actual_code_sha256 = hashlib.sha256(code).hexdigest()
        if len(code) != code_size or actual_code_sha256 != expected_code_sha256:
            raise FirmwarePackageError(
                f"exact X2E APP identity consumer mismatch: {identifier}"
            )
        expected_pointer = APP_RUNTIME_BASE + string_offset
        pointer_records = []
        for pointer_offset in pointer_offsets:
            if pointer_offset + 4 > len(data):
                raise FirmwarePackageError("X2E APP identity pointer is outside input")
            actual_pointer = struct.unpack_from("<I", data, pointer_offset)[0]
            if actual_pointer != expected_pointer:
                raise FirmwarePackageError(
                    f"X2E APP identity pointer mismatch: {identifier}"
                )
            pointer_records.append(
                {
                    "file_offset": f"0x{pointer_offset:08x}",
                    "value": f"0x{actual_pointer:08x}",
                }
            )
        matching_record = next(
            (
                record
                for record in identifier_records
                if int(record["file_offset"], 16) == string_offset
            ),
            None,
        )
        if matching_record is None:
            raise FirmwarePackageError(
                f"X2E APP identity consumer lacks identifier: {identifier}"
            )
        owned_reference = OWNED_X2J_IDENTITY_CONSUMER_REFERENCE["consumers"][
            identifier
        ]
        consumer_records.append(
            {
                "id": identifier,
                "operation": (
                    "copy_full_eight_byte_version"
                    if copy_size == 8
                    else "copy_first_four_version_bytes_for_iap_accessory_info"
                ),
                "copy_size_bytes": copy_size,
                "code_file_offset": f"0x{code_offset:08x}",
                "code_size_bytes": code_size,
                "code_sha256": actual_code_sha256,
                "code_matches_owned_x2j_consumer": True,
                "owned_x2j_code_file_offset": (
                    f"0x{owned_reference['code_file_offset']:08x}"
                ),
                "identifier": matching_record,
                "pointer_literals": pointer_records,
            }
        )
    return {
        "profiled_exact_input": True,
        "input_sha256": digest,
        "version": profile["version"],
        "identifier_count": len(identifier_records),
        "header_identifiers": header_records,
        "runtime_consumers": consumer_records,
        "owned_x2j_reference_app_sha256": OWNED_X2J_IDENTITY_CONSUMER_REFERENCE[
            "app_sha256"
        ],
        "shared_consumer_code_observation": (
            "Both exact X2E APP revisions and the owned X2J APP have byte-identical "
            "code for the two eight-byte subsystem version copies and the four-byte "
            "iAP accessory-information prefix copy. These consumers publish identity; "
            "they do not compare family or select hardware behavior."
        ),
    }


def verify_owned_x2j_additional_identity_semantics(
    data: bytes,
    identifier_records: list[dict[str, Any]],
) -> dict[str, Any]:
    digest = hashlib.sha256(data).hexdigest()
    expected_digest = OWNED_X2J_IDENTITY_CONSUMER_REFERENCE["app_sha256"]
    if digest != expected_digest:
        raise FirmwarePackageError("owned X2J identity semantics require the exact APP")

    records_by_offset = {
        int(record["file_offset"], 16): record for record in identifier_records
    }
    semantic_records = []
    for profile in OWNED_X2J_ADDITIONAL_IDENTITY_PROFILES:
        identifier_offset = profile["identifier_file_offset"]
        identifier_record = records_by_offset.get(identifier_offset)
        if identifier_record is None:
            raise FirmwarePackageError(
                f"owned X2J APP lacks additional identity {profile['id']}"
            )
        if identifier_record["context"] != profile["identifier_value"]:
            raise FirmwarePackageError(
                f"owned X2J APP identity value mismatch: {profile['id']}"
            )

        code_offset = profile["code_file_offset"]
        code_size = profile["code_size_bytes"]
        code = data[code_offset : code_offset + code_size]
        code_digest = hashlib.sha256(code).hexdigest()
        if len(code) != code_size or code_digest != profile["code_sha256"]:
            raise FirmwarePackageError(
                f"owned X2J APP identity consumer mismatch: {profile['id']}"
            )

        expected_pointer = APP_RUNTIME_BASE + identifier_offset
        pointer_records = []
        for pointer_offset in profile["pointer_literal_offsets"]:
            actual_pointer = read_u32_at(
                data,
                pointer_offset,
                f"owned X2J identity pointer at 0x{pointer_offset:08x}",
            )
            if actual_pointer != expected_pointer:
                raise FirmwarePackageError(
                    f"owned X2J APP identity pointer mismatch: {profile['id']}"
                )
            pointer_records.append(
                {
                    "file_offset": f"0x{pointer_offset:08x}",
                    "value": f"0x{actual_pointer:08x}",
                }
            )

        semantic_records.append(
            {
                "id": profile["id"],
                "semantic_class": profile["semantic_class"],
                "identifier": identifier_record,
                "consumed_size_bytes": profile["consumed_size_bytes"],
                "consumer": {
                    "code_file_offset": f"0x{code_offset:08x}",
                    "runtime_address": f"0x{APP_RUNTIME_BASE + code_offset:08x}",
                    "code_size_bytes": code_size,
                    "code_sha256": code_digest,
                    "pointer_literals": pointer_records,
                },
                "direct_observation": profile["direct_observation"],
                "compatibility_boundary": profile["compatibility_boundary"],
            }
        )

    expected_offsets = {
        profile["identifier_file_offset"]
        for profile in OWNED_X2J_ADDITIONAL_IDENTITY_PROFILES
    }
    classified_offsets = {
        int(record["identifier"]["file_offset"], 16) for record in semantic_records
    }
    if classified_offsets != expected_offsets:
        raise FirmwarePackageError("owned X2J additional identity classification is incomplete")
    return {
        "input_sha256": digest,
        "classified_identifier_count": len(semantic_records),
        "records": semantic_records,
        "summary": (
            "The five X2J identifiers without X2E counterparts resolve to one SRAM "
            "layout migration tag, one SRAM directory diagnostic label, one MUM release "
            "metadata copy, and two Bluetooth persistent-state schema tags. None of the "
            "five reviewed consumers selects APP family, vehicle hardware, or executable "
            "ABI. The SRAM and Bluetooth tags still define persistent-data migration "
            "contracts that must be preserved or deliberately reset."
        ),
    }


def project_app_family_rebase(
    data: bytes,
    source_family: str,
    target_family: str,
) -> dict[str, Any]:
    if source_family == target_family:
        raise FirmwarePackageError("APP family rebase requires distinct families")
    if len(source_family) != len(target_family):
        raise FirmwarePackageError("APP family rebase requires equal-width family tokens")
    source_token = source_family.encode("ascii")
    target_token = target_family.encode("ascii")
    inventory = app_family_token_inventory(data, source_family)
    replacement_categories = {
        "header_family",
        "family_bound_posix_path",
        "family_bound_backslash_path",
        "bare_family",
        "identifier",
    }
    unsupported_categories = {"binary_or_unresolved", "unresolved_printable"}
    unsupported = [
        record
        for record in inventory["records"]
        if record["category"] in unsupported_categories
    ]
    if unsupported:
        raise FirmwarePackageError(
            f"unresolved {source_family} family tokens prevent projected rebase"
        )
    replacements = [
        record
        for record in inventory["records"]
        if record["category"] in replacement_categories
    ]
    if not any(record["file_offset"] == "0x00000110" for record in replacements):
        raise FirmwarePackageError("APP family projection lacks header family replacement")

    identity_contract = verify_x2e_identity_rebase_contract(data, inventory)

    patched = bytearray(data)
    replacement_records = []
    for record in replacements:
        offset = int(record["file_offset"], 16)
        actual = bytes(patched[offset : offset + len(source_token)])
        if actual != source_token:
            raise FirmwarePackageError(
                f"APP family token mismatch at 0x{offset:08x}: {actual.hex()}"
            )
        patched[offset : offset + len(source_token)] = target_token
        replacement_records.append(
            {
                "file_offset": record["file_offset"],
                "category": record["category"],
                "context": record["context"],
                "expected_bytes": source_token.hex(),
                "modified_bytes": target_token.hex(),
            }
        )

    checksum_offset = len(patched) - 4
    original_checksum = bytes(patched[checksum_offset:])
    replacement_checksum = (-end_around_word_sum(bytes(patched[:-4]))) & 0xFFFFFFFF
    replacement_checksum_bytes = struct.pack("<I", replacement_checksum)
    patched[checksum_offset:] = replacement_checksum_bytes
    patched_bytes = bytes(patched)
    checksum = trailing_checksum_observation(patched_bytes)
    if not checksum["valid_as_complete_descriptor_region"]:
        raise FirmwarePackageError("projected APP family rebase checksum is invalid")

    residual = app_family_token_inventory(patched_bytes, source_family)
    residual_runtime = [
        record
        for record in residual["records"]
        if record["category"] in replacement_categories
    ]
    if residual_runtime:
        raise FirmwarePackageError("projected APP retains source-family runtime tokens")
    target_paths = app_family_path_inventory(patched_bytes, target_family)
    source_paths = app_family_path_inventory(data, source_family)
    if (
        target_paths["occurrence_count"] != source_paths["occurrence_count"]
        or target_paths["unique_path_count"] != source_paths["unique_path_count"]
    ):
        raise FirmwarePackageError("projected APP family path inventory changed shape")

    excluded_records = [
        record
        for record in inventory["records"]
        if record["category"] not in replacement_categories
    ]
    excluded_serialization = json.dumps(
        excluded_records,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return {
        "source_family": source_family,
        "target_family": target_family,
        "input_size_bytes": len(data),
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "source_token_inventory": {
            "occurrence_count": inventory["occurrence_count"],
            "category_counts": inventory["category_counts"],
        },
        "family_token_replacement_count": len(replacement_records),
        "family_token_replacements": replacement_records,
        "identity_rebase_contract": identity_contract,
        "excluded_token_count": len(excluded_records),
        "excluded_token_categories": dict(
            sorted(
                {
                    category: sum(
                        record["category"] == category for record in excluded_records
                    )
                    for category in {record["category"] for record in excluded_records}
                }.items()
            )
        ),
        "excluded_token_records_sha256": hashlib.sha256(
            excluded_serialization
        ).hexdigest(),
        "checksum_patch": {
            "file_offset": f"0x{checksum_offset:08x}",
            "expected_bytes": original_checksum.hex(),
            "modified_bytes": replacement_checksum_bytes.hex(),
            "result": checksum,
        },
        "output_sha256": hashlib.sha256(patched_bytes).hexdigest(),
        "verification": {
            "source_runtime_token_count_after_rebase": len(residual_runtime),
            "source_diagnostic_token_count_after_rebase": residual[
                "category_counts"
            ].get("source_or_diagnostic_path", 0),
            "target_family_path_occurrence_count": target_paths["occurrence_count"],
            "target_family_unique_path_count": target_paths["unique_path_count"],
            "checksum_valid": True,
        },
        "boundary": (
            "This is an in-memory, same-width data-string and checksum projection. It "
            "does not modify executable instructions, emit a patched image, establish "
            "configuration or resource compatibility, or authorize hardware use. Header, "
            "version, build, runtime identity, and filesystem tokens use the target family; "
            "source and diagnostic paths retain the European build provenance."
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
    report = {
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
    report = {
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
    restart_minimum = max(
        max(offset + size for _name, offset, size in BOT_RESTART_HANDOFF_REGIONS),
        max(BOT_RESTART_HANDOFF_LITERALS) + 4,
    )
    if len(data) >= restart_minimum:
        report["restart_handoff"] = parse_bot_restart_handoff(data)
    predicate_minimum = max(
        max(offset + size for _name, offset, size in BOT_STARTUP_PREDICATE_REGIONS),
        max(BOT_STARTUP_PREDICATE_LITERALS) + 4,
    )
    if len(data) >= predicate_minimum:
        report["startup_predicate"] = parse_bot_startup_predicate(data, family)
    boot_mode_minimum = max(
        max(offset + size for _name, offset, size in BOT_BOOT_MODE_REGIONS),
        max(BOT_BOOT_MODE_LITERALS) + 4,
        max(BOT_BOOT_MODE_COMMAND_TABLE_SLOTS) + 8,
    )
    if len(data) >= boot_mode_minimum:
        report["boot_mode"] = parse_bot_boot_mode(data, family)
    return report


def recover_staged_application(files: dict[str, str]) -> dict[str, Any]:
    unexpected = set(files) - {"active", "temporary", "backup"}
    if unexpected:
        raise FirmwarePackageError(
            f"unexpected staged application roles: {sorted(unexpected)}"
        )
    for role in ("active", "temporary", "backup"):
        value = files.get(role)
        if value is None:
            continue
        if value not in {"installed", "candidate"}:
            raise FirmwarePackageError(
                f"unexpected staged application version for {role}: {value}"
            )
        return {
            "selected_role": role,
            "selected_file": {
                "active": "APP.BIN",
                "temporary": "APP.TMP",
                "backup": "APP.BAK",
            }[role],
            "selected_version": value,
            "normalized_files": {
                "active": value,
                "backup": value,
            },
        }
    raise FirmwarePackageError("no staged application file is selectable")


def load_staging_evidence(
    path: Path,
    expected_app_sha256: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    try:
        raw = path.read_bytes()
        report = json.loads(raw)
    except (OSError, json.JSONDecodeError) as error:
        raise FirmwarePackageError(f"cannot read APP staging evidence {path}: {error}") from error
    if report.get("schema_version") != APP_UPDATE_SCHEMA_VERSION:
        raise FirmwarePackageError("unexpected APP staging evidence schema")
    input_record = report.get("input")
    if not isinstance(input_record, dict) or input_record.get("sha256") != expected_app_sha256:
        raise FirmwarePackageError("APP staging evidence does not bind the owned APP")
    try:
        states = report["staged_update_contract"]["interruption_model"]["states"]
    except (KeyError, TypeError) as error:
        raise FirmwarePackageError("APP staging evidence is missing interruption states") from error
    expected_states = simulate_staged_file_transitions()
    if states != expected_states:
        raise FirmwarePackageError("APP staging evidence interruption states are stale")
    return (
        {
            "path": path.name,
            "size_bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "schema_version": report["schema_version"],
            "source_app_sha256": expected_app_sha256,
        },
        states,
    )


def build_early_application_recovery(
    iso_sets: list[IsoAnalysis],
    staging_evidence_path: Path,
    owned_app_sha256: str,
) -> dict[str, Any]:
    bots = []
    reference_regions: list[dict[str, Any]] | None = None
    for iso in iso_sets:
        for family in iso.report["families"]:
            recovery = family["bot"].get("early_application_recovery")
            if not isinstance(recovery, dict):
                raise FirmwarePackageError(
                    f"BOT {iso.report['id']} {family['family']} lacks application recovery evidence"
                )
            regions = recovery["reviewed_regions"]
            if reference_regions is None:
                reference_regions = regions
            elif regions != reference_regions:
                raise FirmwarePackageError("European BOT recovery regions are not identical")
            bots.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "path": family["bot"]["path"],
                    "version": family["bot"]["version"],
                    "sha256": family["bot"]["sha256"],
                    "path_table_address": recovery["path_table"]["address"],
                }
            )
    if len(bots) != 6 or reference_regions is None:
        raise FirmwarePackageError(f"expected six European BOT recovery inputs, found {len(bots)}")

    staging_evidence, staging_states = load_staging_evidence(
        staging_evidence_path,
        owned_app_sha256,
    )
    recovered_states = []
    for state in staging_states:
        recovery = recover_staged_application(state["files"])
        recovered_states.append(
            {
                "completed_steps": state["completed_steps"],
                "last_step": state["last_step"],
                "files_before_restart": state["files"],
                **recovery,
            }
        )
    candidate_steps = [
        state["completed_steps"]
        for state in recovered_states
        if state["selected_version"] == "candidate"
    ]
    if candidate_steps != list(range(5, 9)):
        raise FirmwarePackageError(
            f"unexpected recovered candidate states: {candidate_steps}"
        )
    if any(
        state["normalized_files"]
        != {
            "active": state["selected_version"],
            "backup": state["selected_version"],
        }
        for state in recovered_states
    ):
        raise FirmwarePackageError("early-loader normalization result is inconsistent")

    return {
        "acquired_bot_count": len(bots),
        "acquired_bots": bots,
        "identical_reviewed_regions_across_all_bots": True,
        "reviewed_regions": reference_regions,
        "selection_priority": ["APP.BIN", "APP.TMP", "APP.BAK"],
        "staging_evidence": staging_evidence,
        "interruption_projection": {
            "states": recovered_states,
            "commit_point": {
                "completed_steps": 5,
                "operation_index": 4,
                "operation": "backup_to_active",
                "effect": (
                    "The candidate becomes APP.BIN and is selected before any remaining "
                    "temporary-file cleanup."
                ),
            },
            "before_commit": "the installed APP is selected and normalized",
            "at_or_after_commit": "the candidate APP is selected and normalized",
        },
        "target_boundary": (
            "All six acquired X1E, X2E, and X3E BOT images contain byte-identical reviewed "
            "recovery code. No X2J BOT flash image has been acquired, so the same behavior on "
            "the owned target remains unverified and is not ready for hardware reliance."
        ),
    }


def build_restart_handoff(
    iso_sets: list[IsoAnalysis],
    app_evidence_path: Path,
    owned_app_sha256: str,
) -> dict[str, Any]:
    try:
        raw = app_evidence_path.read_bytes()
        app_report = json.loads(raw)
    except (OSError, json.JSONDecodeError) as error:
        raise FirmwarePackageError(
            f"cannot read APP restart evidence {app_evidence_path}: {error}"
        ) from error
    if app_report.get("schema_version") != APP_UPDATE_SCHEMA_VERSION:
        raise FirmwarePackageError("unexpected APP restart evidence schema")
    input_record = app_report.get("input")
    if not isinstance(input_record, dict) or input_record.get("sha256") != owned_app_sha256:
        raise FirmwarePackageError("APP restart evidence does not bind the owned APP")
    try:
        app_restart = app_report["restart_contract"]
        app_marker = app_restart["system_reboot_request"]["persistent_marker"]
        app_vector = app_restart["app_to_bot_restart"]["low_level_reset"]
        app_completion = app_restart["program_load_completion"]
        app_mode_one = app_completion["mode_1_restart_owner"]
        app_drive_info = app_completion["drive_info_event_contract"]
        app_auto_eject = app_completion["loading_result_auto_eject"]
    except (KeyError, TypeError) as error:
        raise FirmwarePackageError("APP restart evidence is incomplete") from error

    bots = []
    reference_regions: list[dict[str, Any]] | None = None
    reference_literals: list[dict[str, Any]] | None = None
    reference_marker: dict[str, Any] | None = None
    reference_reset: dict[str, Any] | None = None
    version_local_variants: dict[str, dict[str, Any]] = {}
    for iso in iso_sets:
        for family in iso.report["families"]:
            handoff = family["bot"].get("restart_handoff")
            if not isinstance(handoff, dict):
                raise FirmwarePackageError(
                    f"BOT {iso.report['id']} {family['family']} lacks restart evidence"
                )
            regions = handoff["reviewed_regions"]
            literals = handoff["verified_literals"]
            marker = handoff["loading_mode_marker"]
            reset = handoff["reset"]
            version_local = handoff["version_local_addresses"]
            if reference_regions is None:
                reference_regions = regions
                reference_literals = literals
                reference_marker = marker
                reference_reset = reset
            elif (
                regions != reference_regions
                or literals != reference_literals
                or marker != reference_marker
                or reset != reference_reset
            ):
                raise FirmwarePackageError("European BOT restart handoff code is not identical")
            bots.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "path": family["bot"]["path"],
                    "version": family["bot"]["version"],
                    "sha256": family["bot"]["sha256"],
                }
            )
            variant_key = json.dumps(version_local, sort_keys=True)
            version_local_variants.setdefault(
                variant_key,
                {"addresses": version_local, "bots": []},
            )["bots"].append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                }
            )

    if (
        len(bots) != 6
        or reference_regions is None
        or reference_literals is None
        or reference_marker is None
        or reference_reset is None
    ):
        raise FirmwarePackageError(f"expected six European BOT restart inputs, found {len(bots)}")
    if (
        app_marker.get("address") != reference_marker.get("address")
        or app_marker.get("word_little_endian")
        != reference_marker.get("word_little_endian")
    ):
        raise FirmwarePackageError("APP producer and BOT consumer markers differ")
    bot_vector = reference_reset.get("restart_vector")
    if not isinstance(bot_vector, dict):
        raise FirmwarePackageError("BOT restart evidence is missing vector 0x30")
    if (
        app_vector.get("call_target") != "0xa0000030"
        or app_vector.get("physical_address") != bot_vector.get("runtime_address")
        or app_vector.get("bot_file_offset") != bot_vector.get("file_offset")
    ):
        raise FirmwarePackageError("APP terminal call does not match BOT restart vector")

    return {
        "owned_app": {
            "sha256": owned_app_sha256,
            "evidence_path": app_evidence_path.name,
            "evidence_sha256": hashlib.sha256(raw).hexdigest(),
            "producer_address": app_restart["system_reboot_request"]["address"],
            "marker": app_marker,
            "system_power_handler_address": app_restart[
                "system_power_reboot_handler"
            ]["address"],
            "terminal_call": app_vector,
            "operator_mode_1_completion": app_mode_one,
            "drive_info_event_contract": app_drive_info,
            "loading_result_auto_eject": app_auto_eject,
        },
        "acquired_bot_count": len(bots),
        "acquired_bots": bots,
        "identical_reviewed_regions_across_all_bots": True,
        "reviewed_regions": reference_regions,
        "verified_literals": reference_literals,
        "marker_consumer": reference_marker,
        "reset": reference_reset,
        "version_local_variants": list(version_local_variants.values()),
        "shared_marker_exact": True,
        "direct_restart_vector_match": True,
        "target_boundary": (
            "The owned X2J APP producer and all six acquired European BOT consumers use the "
            "same BOOT marker address and word. The owned APP directly calls P2 address "
            "0xa0000030, which resolves to the byte-identical European BOT restart vector at "
            "file offset 0x30. SYS_Load state 14 owns the ordinary mode-1 restart on DVD "
            "media payload 0x10. The separate direct automatic-eject branch requires the "
            "synthetic SAFE recovery marker 0x3030; that marker is not read from the all-zero "
            "European ZZATTRIB files. No X2J BOT image or X2J package has been acquired, so "
            "target vector and notification behavior remain bounded by the available controls."
        ),
    }


def build_startup_predicate_establishment(
    iso_sets: list[IsoAnalysis],
    app_evidence_path: Path,
    owned_app_sha256: str,
) -> dict[str, Any]:
    try:
        raw = app_evidence_path.read_bytes()
        app_report = json.loads(raw)
    except (OSError, json.JSONDecodeError) as error:
        raise FirmwarePackageError(
            f"cannot read APP predicate evidence {app_evidence_path}: {error}"
        ) from error
    if app_report.get("schema_version") != APP_UPDATE_SCHEMA_VERSION:
        raise FirmwarePackageError("unexpected APP predicate evidence schema")
    input_record = app_report.get("input")
    if not isinstance(input_record, dict) or input_record.get("sha256") != owned_app_sha256:
        raise FirmwarePackageError("APP predicate evidence does not bind the owned APP")
    try:
        app_stage = app_report["transport_contract"]["usb_named_boot_stage"]
        app_establishment = app_stage["entry_condition_establishment"]
        app_predicate = app_establishment["runtime_predicate"]
        app_block = app_predicate["sram_system_block"]
        app_table = app_predicate["backup_region_table"]
        app_regions = {
            region["id"]: region
            for region in app_report["verified_regions"]
            if isinstance(region, dict) and "id" in region
        }
    except (KeyError, TypeError) as error:
        raise FirmwarePackageError("APP predicate evidence is incomplete") from error
    if app_predicate.get("established_by_reachable_app_code") is not False:
        raise FirmwarePackageError("APP predicate evidence reports a reachable APP writer")

    bots = []
    reference: dict[str, Any] | None = None
    reference_loading: dict[str, Any] | None = None
    family_staging = []
    version_local_variants: dict[str, dict[str, Any]] = {}
    shared_keys = (
        "address_model",
        "reviewed_regions",
        "verified_literals",
        "verified_field_literals",
        "sram_system_block",
        "backup_region_table",
        "startup_predicate",
        "reset_path",
        "scope_boundary",
    )
    family_local_keys = ("family_token", "family_root", "stages")
    for iso in iso_sets:
        for family in iso.report["families"]:
            predicate = family["bot"].get("startup_predicate")
            if not isinstance(predicate, dict):
                raise FirmwarePackageError(
                    f"BOT {iso.report['id']} {family['family']} lacks predicate evidence"
                )
            shared = {key: predicate[key] for key in shared_keys}
            loading = {
                key: value
                for key, value in predicate["usb_loading"].items()
                if key not in family_local_keys
            }
            if reference is None:
                reference = shared
                reference_loading = loading
            elif shared != reference or loading != reference_loading:
                raise FirmwarePackageError(
                    "European BOT startup predicate code is not identical"
                )
            bots.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "path": family["bot"]["path"],
                    "version": family["bot"]["version"],
                    "sha256": family["bot"]["sha256"],
                }
            )
            family_staging.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "family_token": predicate["usb_loading"]["family_token"],
                    "family_root": predicate["usb_loading"]["family_root"],
                    "stages": predicate["usb_loading"]["stages"],
                }
            )
            variant_key = json.dumps(predicate["version_local_addresses"], sort_keys=True)
            version_local_variants.setdefault(
                variant_key,
                {"addresses": predicate["version_local_addresses"], "bots": []},
            )["bots"].append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                }
            )

    if len(bots) != 6 or reference is None or reference_loading is None:
        raise FirmwarePackageError(
            f"expected six European BOT predicate inputs, found {len(bots)}"
        )

    bot_regions = {region["id"]: region for region in reference["reviewed_regions"]}
    region_pairs = []
    for app_id, bot_id in APP_TO_BOT_SHARED_PERSISTENCE_REGIONS:
        app_region = app_regions.get(app_id)
        bot_region = bot_regions.get(bot_id)
        if app_region is None or bot_region is None:
            raise FirmwarePackageError(
                f"shared persistence region {app_id} has no reviewed counterpart"
            )
        if (
            app_region["sha256"] != bot_region["sha256"]
            or app_region["size_bytes"] != bot_region["size_bytes"]
        ):
            raise FirmwarePackageError(
                f"shared persistence region {app_id} differs between APP and BOT"
            )
        delta = int(app_region["address"], 16) - int(bot_region["runtime_address"], 16)
        if delta != APP_TO_BOT_SHARED_PERSISTENCE_DELTA:
            raise FirmwarePackageError(
                f"shared persistence region {app_id} uses address delta 0x{delta:08x}"
            )
        region_pairs.append(
            {
                "app_id": app_id,
                "app_address": app_region["address"],
                "bot_id": bot_id,
                "bot_address": bot_region["runtime_address"],
                "size_bytes": bot_region["size_bytes"],
                "sha256": bot_region["sha256"],
            }
        )

    app_sources = {source["id"]: source for source in app_predicate["sources"]}
    app_flag = app_sources.get("sram_system_block_flag")
    app_word = app_sources.get("backup_region_zero_word")
    if app_flag is None or app_word is None:
        raise FirmwarePackageError("APP predicate evidence lacks its persistent sources")
    bot_predicate = reference["startup_predicate"]
    bot_block = reference["sram_system_block"]
    bot_table = reference["backup_region_table"]
    if app_flag["field_offset"] != bot_predicate["field_offset"]:
        raise FirmwarePackageError("APP and BOT predicate field offsets differ")
    if app_word["region_key"] != bot_predicate["backup_region_key"]:
        raise FirmwarePackageError("APP and BOT predicate region keys differ")
    if app_word["region_address"] != bot_table["window_base"]:
        raise FirmwarePackageError("APP and BOT backup region windows differ")
    if app_table["window_limit"] != bot_table["window_limit"]:
        raise FirmwarePackageError("APP and BOT backup region limits differ")
    if app_table["record_bytes"] != bot_table["record_bytes"]:
        raise FirmwarePackageError("APP and BOT backup region records differ")
    if app_block["signature"] != bot_block["signature"]:
        raise FirmwarePackageError("APP and BOT SRAM system-block signatures differ")
    if app_block["requested_bytes"] != bot_block["requested_bytes"]:
        raise FirmwarePackageError("APP and BOT SRAM system-block requests differ")
    if app_block["resource_id"] != bot_block["resource_id"]:
        raise FirmwarePackageError("APP and BOT SRAM system-block resources differ")

    return {
        "owned_app": {
            "sha256": owned_app_sha256,
            "evidence_path": app_evidence_path.name,
            "evidence_sha256": hashlib.sha256(raw).hexdigest(),
            "predicate_handler_address": app_predicate["handler_address"],
            "predicate_setter_address": app_predicate["setter_address"],
            "sole_consumer_address": app_predicate["sole_consumer_address"],
            "required_value": app_predicate["required_value"],
            "sources": app_predicate["sources"],
            "established_by_reachable_app_code": False,
            "restart_conclusion": app_establishment["restart_conclusion"],
        },
        "acquired_bot_count": len(bots),
        "acquired_bots": bots,
        "identical_reviewed_regions_across_all_bots": True,
        "address_model": reference["address_model"],
        "reviewed_regions": reference["reviewed_regions"],
        "verified_literals": reference["verified_literals"],
        "verified_field_literals": reference["verified_field_literals"],
        "sram_system_block": bot_block,
        "backup_region_table": bot_table,
        "startup_predicate": bot_predicate,
        "usb_loading": reference_loading,
        "family_staging": family_staging,
        "version_local_variants": list(version_local_variants.values()),
        "shared_object_code": {
            "region_pairs": region_pairs,
            "app_to_bot_address_delta": f"0x{APP_TO_BOT_SHARED_PERSISTENCE_DELTA:08x}",
            "identical_bytes": True,
            "constant_delta": True,
        },
        "writer_reachability": bot_predicate["writer_reachability"],
        "conclusion": (
            "The five reviewed persistence routines of the owned X2J APP are byte-identical "
            "to their counterparts in all six acquired European BOT images and keep a single "
            "address delta, so both programs link the same compiled object. The routine that "
            "has no reference inside the APP is called from BOT code: the USB component "
            "loader requests the set value after the SKIN stage and after the BOT copy, and "
            "the reviewed reset path requests the clear value. The predicate that selects the "
            "APP startup flash stage is therefore written by the loader rather than by the "
            "application."
        ),
        "reference_completeness": (
            "Each acquired loader image holds the writer address in exactly two aligned "
            "words, resolves them through exactly three 32-bit pool loads into r1, follows "
            "every load with an indirect call, and contains no direct branch within SH-4 "
            "displacement reach of the writer. The three reachable call sites are the two "
            "USB staging commits and the reset-path clear, so no acquired European loader "
            "sets the predicate outside USB component staging."
        ),
        "target_boundary": (
            "All predicate writers observed here belong to European X1E, X2E, and X3E loader "
            "images. No X2J BOT image has been acquired, so the same behavior on the owned "
            "unit is not established, and the persistent SRAM and backup-window contents of "
            "that unit remain unread."
        ),
    }


def build_boot_mode_establishment(
    iso_sets: list[IsoAnalysis],
    app_evidence_path: Path,
    owned_app_sha256: str,
) -> dict[str, Any]:
    try:
        raw = app_evidence_path.read_bytes()
        app_report = json.loads(raw)
    except (OSError, json.JSONDecodeError) as error:
        raise FirmwarePackageError(
            f"cannot read APP boot-mode evidence {app_evidence_path}: {error}"
        ) from error
    if app_report.get("schema_version") != APP_UPDATE_SCHEMA_VERSION:
        raise FirmwarePackageError("unexpected APP boot-mode evidence schema")
    input_record = app_report.get("input")
    if not isinstance(input_record, dict) or input_record.get("sha256") != owned_app_sha256:
        raise FirmwarePackageError("APP boot-mode evidence does not bind the owned APP")
    try:
        app_stage = app_report["transport_contract"]["usb_named_boot_stage"]
        app_establishment = app_stage["entry_condition_establishment"]
        app_boot_mode = app_establishment["boot_mode"]
        app_writers = {
            writer["id"]: writer
            for writer in app_establishment["unreferenced_state_writers"]
        }
        app_regions = {
            region["id"]: region
            for region in app_report["verified_regions"]
            if isinstance(region, dict) and "id" in region
        }
    except (KeyError, TypeError) as error:
        raise FirmwarePackageError("APP boot-mode evidence is incomplete") from error
    if app_boot_mode.get("established_by_reachable_app_code") is not False:
        raise FirmwarePackageError("APP boot-mode evidence reports a reachable APP writer")
    app_setter = app_writers.get("boot_mode_setter")
    if app_setter is None or app_setter.get("reachable_in_image") is not False:
        raise FirmwarePackageError("APP boot-mode setter is not reported as unreferenced")

    shared_keys = (
        "address_model",
        "reviewed_regions",
        "verified_literals",
        "source_register",
        "selector_map",
        "loader_state",
        "system_initializer",
        "application_state_addresses",
        "references_application_boot_mode_state",
        "scope_boundary",
    )
    bots = []
    reference: dict[str, Any] | None = None
    reference_setter: dict[str, Any] | None = None
    family_sources = []
    version_local_variants: dict[str, dict[str, Any]] = {}
    for iso in iso_sets:
        for family in iso.report["families"]:
            boot_mode = family["bot"].get("boot_mode")
            if not isinstance(boot_mode, dict):
                raise FirmwarePackageError(
                    f"BOT {iso.report['id']} {family['family']} lacks boot-mode evidence"
                )
            shared = {key: boot_mode[key] for key in shared_keys}
            setter = {
                key: value
                for key, value in boot_mode["loader_setter_reference"].items()
                if key != "command_table_slot"
            }
            if reference is None:
                reference = shared
                reference_setter = setter
            elif shared != reference or setter != reference_setter:
                raise FirmwarePackageError(
                    "European BOT boot-mode code is not identical"
                )
            bots.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "path": family["bot"]["path"],
                    "version": family["bot"]["version"],
                    "sha256": family["bot"]["sha256"],
                }
            )
            family_sources.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "removable_source": boot_mode["removable_source_selection"][
                        "removable_source"
                    ],
                    "device_source": boot_mode["removable_source_selection"][
                        "device_source"
                    ],
                }
            )
            variant_key = boot_mode["loader_setter_reference"]["command_table_slot"]
            version_local_variants.setdefault(
                variant_key,
                {"command_table_slot": variant_key, "bots": []},
            )["bots"].append(
                {"image_id": iso.report["id"], "family": family["family"]}
            )

    if len(bots) != 6 or reference is None or reference_setter is None:
        raise FirmwarePackageError(
            f"expected six European BOT boot-mode inputs, found {len(bots)}"
        )

    bot_register = reference["source_register"]
    if app_boot_mode["source_register_address"] != bot_register["address"]:
        raise FirmwarePackageError("APP and BOT boot-mode registers differ")
    if app_boot_mode["source_register_width_bits"] != bot_register["width_bits"]:
        raise FirmwarePackageError("APP and BOT boot-mode register widths differ")
    if app_boot_mode["selector_mask"] != bot_register["selector_mask"]:
        raise FirmwarePackageError("APP and BOT boot-mode selector masks differ")
    if app_boot_mode["selector_for_required_mode"] != bot_register["selector_for_mode_one"]:
        raise FirmwarePackageError("APP and BOT boot-mode selectors for mode 1 differ")
    if app_boot_mode["required_register_bits_set"] != bot_register[
        "required_register_bits_set"
    ]:
        raise FirmwarePackageError("APP and BOT boot-mode register bits differ")
    bot_state = reference["loader_state"]
    if app_boot_mode["decode_runs_once_per_start"] is not True or bot_state[
        "decode_runs_once_per_start"
    ] is not True:
        raise FirmwarePackageError("boot-mode decoding is not reported as one-shot")
    application_addresses = {
        "state_address": app_boot_mode["state_address"],
        "one_shot_guard_address": app_boot_mode["one_shot_guard_address"],
        "selector_state_address": app_boot_mode["selector_state_address"],
        "code_state_address": app_boot_mode["code_state_address"],
    }
    loader_addresses = {
        key: bot_state[key] for key in application_addresses
    }
    if set(application_addresses.values()) & set(loader_addresses.values()):
        raise FirmwarePackageError("APP and BOT boot-mode state addresses overlap")
    observed_absent = {
        record["address"] for record in reference["application_state_addresses"]
    }
    if set(application_addresses.values()) != observed_absent:
        raise FirmwarePackageError(
            "BOT evidence does not cover every application boot-mode address"
        )

    bot_regions = {region["id"]: region for region in reference["reviewed_regions"]}
    shared_modules = []
    for label, pairs, delta in (
        ("boot_mode", APP_TO_BOT_SHARED_BOOT_MODE_REGIONS, APP_TO_BOT_SHARED_BOOT_MODE_DELTA),
        (
            "system_initializer",
            APP_TO_BOT_SHARED_SYSTEM_INIT_REGIONS,
            APP_TO_BOT_SHARED_SYSTEM_INIT_DELTA,
        ),
    ):
        region_pairs = []
        for app_id, bot_id in pairs:
            app_region = app_regions.get(app_id)
            bot_region = bot_regions.get(bot_id)
            if app_region is None or bot_region is None:
                raise FirmwarePackageError(
                    f"shared boot-mode region {app_id} has no reviewed counterpart"
                )
            if (
                app_region["sha256"] != bot_region["sha256"]
                or app_region["size_bytes"] != bot_region["size_bytes"]
            ):
                raise FirmwarePackageError(
                    f"shared boot-mode region {app_id} differs between APP and BOT"
                )
            observed = int(app_region["address"], 16) - int(
                bot_region["runtime_address"], 16
            )
            if observed != delta:
                raise FirmwarePackageError(
                    f"shared boot-mode region {app_id} uses address delta 0x{observed:08x}"
                )
            region_pairs.append(
                {
                    "app_id": app_id,
                    "app_address": app_region["address"],
                    "bot_id": bot_id,
                    "bot_address": bot_region["runtime_address"],
                    "size_bytes": bot_region["size_bytes"],
                    "sha256": bot_region["sha256"],
                }
            )
        shared_modules.append(
            {
                "id": label,
                "region_pairs": region_pairs,
                "app_to_bot_address_delta": f"0x{delta:08x}",
                "identical_bytes": True,
                "constant_delta": True,
            }
        )

    return {
        "owned_app": {
            "sha256": owned_app_sha256,
            "evidence_path": app_evidence_path.name,
            "evidence_sha256": hashlib.sha256(raw).hexdigest(),
            "decoder_address": app_boot_mode["decoder_address"],
            "getter_address": app_boot_mode["getter_address"],
            "setter_address": app_setter["address"],
            "setter_reference_count": app_setter["literal_pool_reference_count"],
            "setter_reachable_in_image": False,
            "state_addresses": application_addresses,
            "required_mode": 1,
            "established_by_reachable_app_code": False,
            "restart_conclusion": app_establishment["restart_conclusion"],
        },
        "acquired_bot_count": len(bots),
        "acquired_bots": bots,
        "identical_reviewed_regions_across_all_bots": True,
        "address_model": reference["address_model"],
        "reviewed_regions": reference["reviewed_regions"],
        "verified_literals": reference["verified_literals"],
        "source_register": bot_register,
        "selector_map": reference["selector_map"],
        "program_local_state": {
            "application": application_addresses,
            "loader": loader_addresses,
            "shared_addresses": [],
        },
        "shared_object_code": shared_modules,
        "loader_setter_reference": reference_setter,
        "removable_source_selection": {
            "selector_address": "0x000307d8",
            "test_mode": BOT_BOOT_MODE_REMOVABLE_TEST_MODE,
            "rule": (
                "Loader mode 5 resolves the removable program-disc skin source, and every "
                "other mode resolves the installed /dev1 source."
            ),
        },
        "family_sources": family_sources,
        "version_local_variants": list(version_local_variants.values()),
        "conclusion": (
            "The owned X2J APP and all six acquired European BOT images link the same "
            "compiled boot-mode module and the same system initializer, each at its own "
            "constant address delta. Both decode external register 0xb80f0022 once per start "
            "through the same inverted three-bit selector and the same eight-mode map, and "
            "each stores the result in its own program-local word. No acquired loader image "
            "references an application boot-mode address. The application setter has no "
            "reference at all, and the loader setter has exactly one: a debug console command "
            "that writes the loader-private word. Boot mode 1 in the application is therefore "
            "established only by the external register at application start, so a package "
            "pass, a restart, or loader activity cannot enter the startup flash stage on its "
            "own."
        ),
        "target_boundary": (
            "All boot-mode code observed here belongs to the owned X2J APP and to European "
            "X1E, X2E, and X3E loader images. No X2J BOT image has been acquired, the "
            "external register state of the owned unit has not been read, and the physical "
            "source of register bits 3 to 5 is not established."
        ),
    }


def build_candidate_family_startup_flash_commit(
    iso_sets: list[IsoAnalysis],
    owned_comparison: dict[str, Any],
    app_evidence_path: Path,
) -> dict[str, Any]:
    try:
        raw = app_evidence_path.read_bytes()
        app_report = json.loads(raw)
    except (OSError, json.JSONDecodeError) as error:
        raise FirmwarePackageError(
            f"cannot read APP startup flash evidence {app_evidence_path}: {error}"
        ) from error
    if app_report.get("schema_version") != APP_UPDATE_SCHEMA_VERSION:
        raise FirmwarePackageError("unexpected APP startup flash evidence schema")

    owned_app = owned_comparison["owned"]["app"]
    if app_report.get("input", {}).get("sha256") != owned_app["sha256"]:
        raise FirmwarePackageError(
            "APP startup flash evidence does not bind the owned APP"
        )
    owned_loader = owned_app.get("startup_flash_commit")
    if not isinstance(owned_loader, dict):
        raise FirmwarePackageError("owned APP lacks startup flash commit evidence")
    try:
        semantic_contract = app_report["transport_contract"][
            "usb_named_boot_stage"
        ]
        flash_bridge = app_report["staged_update_contract"][
            "flash_source_to_destination_bridge"
        ]
        app_regions = {
            region["id"]: region for region in app_report["verified_regions"]
        }
    except (KeyError, TypeError) as error:
        raise FirmwarePackageError(
            "APP startup flash semantic evidence is incomplete"
        ) from error

    expected_owned_paths = [
        record["path"] for record in owned_loader["source_paths"]
    ]
    if semantic_contract.get("source_paths") != expected_owned_paths:
        raise FirmwarePackageError(
            "owned APP startup flash source-path evidence disagrees"
        )
    if (
        semantic_contract.get("early_dispatch_address")
        != owned_loader["call_chain"]["early_dispatch_address"]
        or semantic_contract.get("handler_address")
        != owned_loader["call_chain"]["handler_address"]
    ):
        raise FirmwarePackageError(
            "owned APP startup flash entry addresses disagree"
        )
    for region in owned_loader["code_identity"]["regions"]:
        if region["id"] == "boot_stage_splash_loader":
            continue
        app_region = app_regions.get(region["id"])
        if app_region is None or any(
            app_region.get(field) != region[field]
            for field in ("size_bytes", "sha256")
        ):
            raise FirmwarePackageError(
                f"owned APP startup flash region evidence disagrees: {region['id']}"
            )

    acquired_apps = []
    for iso in iso_sets:
        for family_record in iso.report["families"]:
            app = family_record["app"]
            bot = family_record["bot"]
            loader = app.get("startup_flash_commit")
            if not isinstance(loader, dict):
                raise FirmwarePackageError(
                    f"APP {iso.report['id']} {family_record['family']} lacks "
                    "startup flash commit evidence"
                )
            if (
                app["family"] != bot["loading_mode_family_probe"]["value"]
                or app["family"] != family_record["family"]
            ):
                raise FirmwarePackageError(
                    "APP and BOT candidate families do not match"
                )
            if loader["code_identity"] != owned_loader["code_identity"]:
                raise FirmwarePackageError(
                    "European APP startup flash code is not identical to owned X2J"
                )
            expected_paths = [
                f"/dev1/{family_record['family']}/BOT/",
                f"/dev1/{family_record['family']}/SKIN/SPLASH/",
            ]
            if [record["path"] for record in loader["source_paths"]] != expected_paths:
                raise FirmwarePackageError(
                    "European APP startup flash paths do not match its family"
                )
            acquired_apps.append(
                {
                    "image_id": iso.report["id"],
                    "family": family_record["family"],
                    "path": app["path"],
                    "version": app["version"],
                    "sha256": app["sha256"],
                    "paired_bot_version": bot["version"],
                    "source_paths": loader["source_paths"],
                    "call_chain": loader["call_chain"],
                    "entry_conditions": loader["entry_conditions"],
                }
            )
    if len(acquired_apps) != 6:
        raise FirmwarePackageError(
            f"expected six European APP startup flash inputs, found {len(acquired_apps)}"
        )

    candidate_observation = flash_bridge["cross_family_same_pass_observation"]
    candidate_targets = candidate_observation["candidate_targets"]
    if candidate_targets != [
        "/{candidate_bot_family}/SKIN",
        "/{candidate_bot_family}/BOT/BOT.BIN",
    ]:
        raise FirmwarePackageError("candidate-family flash bridge paths are stale")

    return {
        "owned_reference": {
            "family": owned_app["family"],
            "version": owned_app["version"],
            "sha256": owned_app["sha256"],
            "app_evidence_path": app_evidence_path.name,
            "app_evidence_sha256": hashlib.sha256(raw).hexdigest(),
            "source_paths": owned_loader["source_paths"],
            "call_chain": owned_loader["call_chain"],
        },
        "acquired_app_count": len(acquired_apps),
        "acquired_apps": acquired_apps,
        "identical_reviewed_code_across_owned_and_acquired_apps": True,
        "shared_code_identity": owned_loader["code_identity"],
        "semantic_reference": {
            "compiled_loader_name": semantic_contract["compiled_loader_name"],
            "entry_conditions": semantic_contract["entry_conditions"],
            "maximum_boot_payload_bytes": semantic_contract[
                "maximum_boot_payload_bytes"
            ],
            "destination": semantic_contract["destination"],
            "staging_cleanup": semantic_contract["staging_cleanup"],
            "classification": semantic_contract["classification"],
        },
        "candidate_family_path_alignment": {
            "storage_selector": 1,
            "mode_2_candidate_targets": candidate_targets,
            "startup_source_templates": [
                "/dev1/{running_app_family}/BOT/",
                "/dev1/{running_app_family}/SKIN/SPLASH/",
            ],
            "paired_app_and_bot_family_match_on_all_acquired_branches": True,
            "direct_observation": (
                "Mode 2 places BOT.BIN and the SKIN tree below storage selector 1 under "
                "the candidate BOT family. Every paired European APP compiles the same "
                "family into its /dev1 BOT and SKIN/SPLASH startup paths. Once that APP "
                "is running and the three entry conditions pass, the startup stage "
                "consumes the candidate-family BOT and SPLASH staging data."
            ),
        },
        "resolved_handoff": {
            "candidate_family_startup_consumer_identified": True,
            "candidate_splash_consumer_identified": True,
            "conditional_on_new_family_app_execution": True,
            "required_entry_conditions": owned_loader["entry_conditions"],
        },
        "remaining_boundary": (
            "The exact code and family-relative path alignment identify the missing "
            "candidate-family startup consumer. A restarted APP establishes execution "
            "mode 2 by itself, while boot mode 1 comes from external register bits and "
            "the runtime predicate comes from two persistent locations that no reachable "
            "code in the reviewed image writes. Automatic entry after an ordinary "
            "package restart is therefore not established, and European component and "
            "hardware compatibility remain open."
        ),
    }


def parse_dsp(data: bytes) -> dict[str, Any]:
    version = read_ascii_at(data, 0, 16, "DSP version")
    checksum = trailing_checksum_observation(data)
    if not checksum["valid_as_complete_descriptor_region"]:
        raise FirmwarePackageError(f"DSP trailing checksum is invalid for {version}")
    return {"version": version, "trailing_checksum": checksum}


def decode_fixed_ascii(data: bytes, field: str) -> str:
    try:
        return data.rstrip(b" \x00").decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError(f"{field} is not ASCII") from error


def unclaimed_payload_ranges(
    data: bytes,
    first_payload_offset: int,
    payload_end: int,
    intervals: list[tuple[int, int]],
) -> list[dict[str, Any]]:
    cursor = first_payload_offset
    gaps: list[dict[str, Any]] = []
    for start, end in intervals:
        if start < cursor:
            raise FirmwarePackageError(
                "peripheral payload segments overlap or are unsorted"
            )
        if start > cursor:
            gap = data[cursor:start]
            gaps.append(
                {
                    "file_offset": f"0x{cursor:08x}",
                    "size_bytes": len(gap),
                    "sha256": hashlib.sha256(gap).hexdigest(),
                    "all_zero": not any(gap),
                }
            )
        cursor = end
    if cursor > payload_end:
        raise FirmwarePackageError("peripheral payload segment exceeds checksum boundary")
    if cursor < payload_end:
        gap = data[cursor:payload_end]
        gaps.append(
            {
                "file_offset": f"0x{cursor:08x}",
                "size_bytes": len(gap),
                "sha256": hashlib.sha256(gap).hexdigest(),
                "all_zero": not any(gap),
            }
        )
    return gaps


def parse_common_peripheral_container(data: bytes) -> dict[str, Any]:
    try:
        observation = pld_container_observation(data)
    except AppImageError as error:
        raise FirmwarePackageError(f"invalid common PLD container: {error}") from error
    if not observation["all_segments_within_file_before_checksum"]:
        raise FirmwarePackageError("common PLD segment exceeds checksum boundary")
    if not observation["checksum"]["valid"]:
        raise FirmwarePackageError("common PLD trailing checksum is invalid")

    count = observation["segment_count"]
    table_end = 0x50 + count * observation["segment_record_size_bytes"]
    payload_end = len(data) - 4
    intervals: list[tuple[int, int]] = []
    segments = []
    for record in observation["segments"]:
        source_offset = int(record["source_offset"], 16)
        size_bytes = record["size_bytes"]
        end_offset = source_offset + size_bytes
        if source_offset < table_end:
            raise FirmwarePackageError("common PLD payload overlaps its segment table")
        metadata = bytes.fromhex(record["metadata_hex"])
        payload = data[source_offset:end_offset]
        intervals.append((source_offset, end_offset))
        segments.append(
            {
                **record,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "metadata_ascii_observation": {
                    "first_8_bytes": decode_fixed_ascii(
                        metadata[:8], "common PLD segment metadata prefix"
                    ),
                    "remaining_16_bytes": decode_fixed_ascii(
                        metadata[8:], "common PLD segment metadata suffix"
                    ),
                },
            }
        )
    gaps = unclaimed_payload_ranges(data, table_end, payload_end, intervals)
    return {
        **observation,
        "format": "pld_common_segment_container",
        "segments": segments,
        "segment_table_end_file_offset": f"0x{table_end:08x}",
        "payload_end_file_offset": f"0x{payload_end:08x}",
        "unclaimed_payload_ranges": gaps,
        "segments_exactly_cover_payload_area": not gaps,
        "evidence_boundary": (
            "The exact bytes conform to the recovered common PLD segment and "
            "big-endian checksum structure. This does not establish target-unit "
            "compatibility or authorize an upload."
        ),
    }


def parse_btfw_container(data: bytes) -> dict[str, Any]:
    record_table_offset = 0x50
    minimum_size = record_table_offset + 2 * 0x50 + 4
    if len(data) < minimum_size or len(data) % 4:
        raise FirmwarePackageError("BTFW container has an invalid size")
    version_raw = data[:8]
    version = decode_fixed_ascii(version_raw, "BTFW version")
    if not version:
        raise FirmwarePackageError("BTFW version is empty")
    file_count = read_u32_at(data, 0x40, "BTFW file count")
    record_stride = read_u32_at(data, 0x44, "BTFW record stride")
    if file_count != 2:
        raise FirmwarePackageError(f"BTFW file count must be 2, got {file_count}")
    if record_stride != 0x50:
        raise FirmwarePackageError(
            f"BTFW record stride must be 0x50, got 0x{record_stride:x}"
        )

    payload_end = len(data) - 4
    table_end = record_table_offset + file_count * record_stride
    records = []
    intervals: list[tuple[int, int]] = []
    for index in range(file_count):
        record_offset = record_table_offset + index * record_stride
        source_offset = read_u32_at(
            data, record_offset, f"BTFW record {index} source offset"
        )
        size_bytes = read_u32_at(
            data, record_offset + 4, f"BTFW record {index} size"
        )
        end_offset = source_offset + size_bytes
        if not size_bytes:
            raise FirmwarePackageError(f"BTFW record {index} has an empty payload")
        if source_offset < table_end or end_offset > payload_end:
            raise FirmwarePackageError(
                f"BTFW record {index} payload is outside the payload area"
            )
        name = decode_fixed_ascii(
            data[record_offset + 0x10 : record_offset + 0x18],
            f"BTFW record {index} name",
        )
        extension = decode_fixed_ascii(
            data[record_offset + 0x18 : record_offset + 0x1C],
            f"BTFW record {index} extension",
        )
        if name == "BTFW." and extension == "sub":
            role = "sub_firmware"
        elif name == f"{version}." and extension == "mot":
            role = "motor_firmware"
        else:
            raise FirmwarePackageError(
                f"BTFW record {index} has an unsupported name pair "
                f"{name!r}/{extension!r}"
            )
        payload = data[source_offset:end_offset]
        intervals.append((source_offset, end_offset))
        records.append(
            {
                "index": index,
                "record_file_offset": f"0x{record_offset:08x}",
                "source_offset": f"0x{source_offset:08x}",
                "size_bytes": size_bytes,
                "end_offset": f"0x{end_offset:08x}",
                "sha256": hashlib.sha256(payload).hexdigest(),
                "date_field": decode_fixed_ascii(
                    data[record_offset + 8 : record_offset + 0x10],
                    f"BTFW record {index} date",
                ),
                "name": name,
                "extension": extension,
                "role": role,
                "u32_at_record_offset_0x1c": read_u32_at(
                    data,
                    record_offset + 0x1C,
                    f"BTFW record {index} u32 at 0x1c",
                ),
                "opaque_tail_hex": data[
                    record_offset + 0x20 : record_offset + record_stride
                ].hex(),
            }
        )

    checksum = pld_trailing_checksum_observation(data)
    if not checksum["valid"]:
        raise FirmwarePackageError("BTFW trailing checksum is invalid")
    role_counts = {
        role: sum(record["role"] == role for record in records)
        for role in ("sub_firmware", "motor_firmware")
    }
    if role_counts != {"sub_firmware": 1, "motor_firmware": 1}:
        raise FirmwarePackageError(
            "BTFW container must contain exactly one sub and one motor payload"
        )
    gaps = unclaimed_payload_ranges(data, table_end, payload_end, intervals)
    motor_record = next(
        record for record in records if record["role"] == "motor_firmware"
    )
    return {
        "format": "btfw_two_record_container",
        "version_field": {
            "file_offset": "0x00000000",
            "size_bytes": 8,
            "raw_hex": version_raw.hex(),
            "ascii_before_nul": version,
        },
        "file_count": file_count,
        "file_count_file_offset": "0x00000040",
        "record_stride_bytes": record_stride,
        "record_stride_file_offset": "0x00000044",
        "record_table_file_offset": f"0x{record_table_offset:08x}",
        "record_table_end_file_offset": f"0x{table_end:08x}",
        "records": records,
        "motor_record_index": motor_record["index"],
        "payload_end_file_offset": f"0x{payload_end:08x}",
        "unclaimed_payload_ranges": gaps,
        "checksum": checksum,
        "runtime_reader_contract": {
            "file_count_seek_offset": "0x00000040",
            "required_file_count": 2,
            "first_name_probe_offset": "0x00000060",
            "second_name_probe_offset": "0x000000b0",
            "first_record_offset": "0x00000050",
            "second_record_offset": "0x000000a0",
            "selected_record_fields": [
                "little-endian source offset",
                "little-endian size",
            ],
        },
        "evidence_boundary": (
            "The record geometry and selected motor-record fields are bound to the "
            "reviewed APP reader. Whole-file checksum conformance is a direct byte "
            "observation and does not by itself identify the runtime checksum consumer."
        ),
    }


def analyze_peripheral_payloads(
    iso: IsoImage,
    family: str,
    files_by_path: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    specs = (
        ("SUB_CPU", "SUB_CPU", parse_common_peripheral_container),
        ("DVD_MEC", "DVD_MEC", parse_common_peripheral_container),
        ("BTFW", "BTFW", parse_btfw_container),
    )
    payloads = []
    for component, directory, parser in specs:
        prefix = f"ZZPROG/{family}/ECU_UP/{directory}/"
        entry = find_single_file(iso.entries, prefix)
        data = iso.read_file(entry)
        payloads.append(
            {
                "component": component,
                "path": entry.path,
                "size_bytes": entry.size_bytes,
                "sha256": files_by_path[entry.path]["sha256"],
                "container": parser(data),
            }
        )

    ecu_prefix = f"ZZPROG/{family}/ECU_UP/"
    source_files = sorted(
        entry.path
        for entry in iso.entries
        if not entry.is_directory and entry.path.startswith(ecu_prefix)
    )
    expected_files = sorted(payload["path"] for payload in payloads)
    if source_files != expected_files:
        raise FirmwarePackageError(
            f"unexpected {family} peripheral source files: {source_files}"
        )
    empty_directories = sorted(
        entry.path
        for entry in iso.entries
        if entry.is_directory
        and entry.path.startswith(ecu_prefix)
        and not any(
            not candidate.is_directory
            and candidate.path.startswith(f"{entry.path}/")
            for candidate in iso.entries
        )
    )
    return {
        "payload_file_count": len(payloads),
        "payloads": payloads,
        "empty_source_directories": empty_directories,
        "all_payload_checksums_valid": all(
            payload["container"]["checksum"]["valid"] for payload in payloads
        ),
        "scope_boundary": (
            "Only the three in-scope peripheral firmware files are read. Empty audio, "
            "display, and DTV directories are recorded without synthesizing payloads."
        ),
    }


def immediate_children(entries: Iterable[IsoEntry], parent: str) -> set[str]:
    prefix = f"{parent}/" if parent else ""
    children: set[str] = set()
    for entry in entries:
        if not entry.path.startswith(prefix):
            continue
        remainder = entry.path[len(prefix) :]
        if remainder and "/" not in remainder:
            children.add(remainder)
    return children


def find_single_file(entries: Iterable[IsoEntry], prefix: str) -> IsoEntry:
    matches = [
        entry for entry in entries if not entry.is_directory and entry.path.startswith(prefix)
    ]
    if len(matches) != 1:
        raise FirmwarePackageError(
            f"expected exactly one file below {prefix}, found {len(matches)}"
        )
    return matches[0]


def component_counts(records: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in records:
        counts[record["class"]] = counts.get(record["class"], 0) + 1
    return dict(sorted(counts.items()))


def family_invariants(files_by_path: dict[str, dict[str, Any]]) -> dict[str, Any]:
    by_family: dict[str, dict[str, str]] = {}
    for family in EXPECTED_FAMILIES:
        prefix = f"ZZPROG/{family}/"
        by_family[family] = {
            path[len(prefix) :]: record["sha256"]
            for path, record in files_by_path.items()
            if path.startswith(prefix)
        }
    component_prefixes = {
        "dsp": ("DSP/",),
        "ecu": ("ECU_UP/",),
        "language": ("LANG/",),
        "skin": ("SKIN/",),
        "package_metadata": ("ZZATTRIB.DAT",),
    }
    results: dict[str, bool] = {}
    for name, prefixes in component_prefixes.items():
        selected = []
        for family in EXPECTED_FAMILIES:
            selected.append(
                {
                    path: digest
                    for path, digest in by_family[family].items()
                    if path.startswith(prefixes)
                }
            )
        results[f"{name}_identical_across_families"] = selected[0] == selected[1] == selected[2]
    peripheral_suffixes = (
        "ECU_UP/SUB_CPU/VCAN_SUB.BIN",
        "ECU_UP/DVD_MEC/DVDMEC00.BIN",
        "ECU_UP/BTFW/BT_E0450",
    )
    results["peripheral_payloads_identical_across_families"] = all(
        len(
            {
                files_by_path[f"ZZPROG/{family}/{suffix}"]["sha256"]
                for family in EXPECTED_FAMILIES
            }
        )
        == 1
        for suffix in peripheral_suffixes
    )
    return results


def analyze_iso(image_id: str, path: Path) -> IsoAnalysis:
    image_identity = hash_file(path)
    with IsoImage(path) as iso:
        top_level = immediate_children(iso.entries, "")
        if top_level != EXPECTED_TOP_LEVEL:
            raise FirmwarePackageError(
                f"unexpected ISO top-level entries: {sorted(top_level)}"
            )
        families = tuple(sorted(immediate_children(iso.entries, "ZZPROG")))
        if families != EXPECTED_FAMILIES:
            raise FirmwarePackageError(f"unexpected package families: {families}")
        for family in families:
            children = immediate_children(iso.entries, f"ZZPROG/{family}")
            if children != EXPECTED_FAMILY_ENTRIES:
                raise FirmwarePackageError(
                    f"unexpected {family} component set: {sorted(children)}"
                )

        file_records = [iso.hash_entry(entry) for entry in iso.entries if not entry.is_directory]
        files_by_path = {record["path"]: record for record in file_records}
        if len(files_by_path) != len(file_records):
            raise FirmwarePackageError("duplicate file path in ISO manifest")

        mmain_entry = next(entry for entry in iso.entries if entry.path == "MMAIN001.DAT")
        mmain = parse_mmain(iso.read_file(mmain_entry))
        family_reports: list[dict[str, Any]] = []
        for family in families:
            app_entry = find_single_file(iso.entries, f"ZZPROG/{family}/APP/")
            bot_entry = find_single_file(iso.entries, f"ZZPROG/{family}/BOT/")
            dsp_entry = find_single_file(iso.entries, f"ZZPROG/{family}/DSP/")
            attrib_entry = next(
                entry for entry in iso.entries if entry.path == f"ZZPROG/{family}/ZZATTRIB.DAT"
            )
            lang_entry = next(
                entry
                for entry in iso.entries
                if entry.path == f"ZZPROG/{family}/LANG/LANGVER.DAT"
            )
            app_data = iso.read_file(app_entry)
            bot_data = iso.read_file(bot_entry)
            dsp_data = iso.read_file(dsp_entry)
            attrib = iso.read_file(attrib_entry)
            langver = iso.read_file(lang_entry)
            if len(attrib) != 8:
                raise FirmwarePackageError(f"unexpected {family} ZZATTRIB.DAT size")
            if len(langver) != 8:
                raise FirmwarePackageError(f"unexpected {family} LANGVER.DAT size")
            try:
                langver_text = langver.decode("ascii")
            except UnicodeDecodeError as error:
                raise FirmwarePackageError(f"non-ASCII {family} LANGVER.DAT") from error
            voice_prefix = f"ZZPROG/{family}/LANG/VOICE/"
            voice_directories = sorted(
                {
                    entry.path[len(voice_prefix) :].split("/", 1)[0]
                    for entry in iso.entries
                    if entry.is_directory and entry.path.startswith(voice_prefix)
                }
            )
            app_report = parse_app(
                app_data,
                family,
                app_entry.path.rsplit("/", 1)[-1],
            )
            if family == "X2E":
                app_report["x2j_family_rebase_projection"] = project_app_family_rebase(
                    app_data,
                    source_family=family,
                    target_family="X2J",
                )
            app_report["loader_directory_record"] = {
                "fpass": {
                    "record_offset": "0x00",
                    "value": app_entry.path,
                },
                **app_report["loader_directory_record"],
            }
            configuration_prefix = f"ZZPROG/{family}/CNFTBL/"
            configuration_files = sorted(
                record["path"]
                for record in file_records
                if record["path"].startswith(configuration_prefix)
            )
            peripheral_payloads = analyze_peripheral_payloads(
                iso,
                family,
                files_by_path,
            )
            family_reports.append(
                {
                    "family": family,
                    "app": {
                        "path": app_entry.path,
                        "size_bytes": app_entry.size_bytes,
                        "sha256": files_by_path[app_entry.path]["sha256"],
                        **app_report,
                    },
                    "bot": {
                        "path": bot_entry.path,
                        "size_bytes": bot_entry.size_bytes,
                        "sha256": files_by_path[bot_entry.path]["sha256"],
                        **parse_bot(bot_data, family, bot_entry.path.rsplit("/", 1)[-1]),
                    },
                    "dsp": {
                        "path": dsp_entry.path,
                        "size_bytes": dsp_entry.size_bytes,
                        "sha256": files_by_path[dsp_entry.path]["sha256"],
                        **parse_dsp(dsp_data),
                    },
                    "zzattrib": {
                        "path": attrib_entry.path,
                        "size_bytes": len(attrib),
                        "raw_hex": attrib.hex(),
                        "little_endian_u16_words": list(struct.unpack("<4H", attrib)),
                    },
                    "language": {
                        "version": langver_text,
                        "voice_directories": voice_directories,
                    },
                    "configuration": {
                        "package_path": f"ZZPROG/{family}/CNFTBL",
                        "payload_file_count": len(configuration_files),
                        "payload_files": configuration_files,
                        "package_directory_empty": not configuration_files,
                    },
                    "peripheral_update": peripheral_payloads,
                }
            )

        empty_directories = []
        for entry in iso.entries:
            if not entry.is_directory:
                continue
            prefix = f"{entry.path}/"
            if not any(
                not candidate.is_directory and candidate.path.startswith(prefix)
                for candidate in iso.entries
            ):
                empty_directories.append(entry.path)

        report = {
            "id": image_id,
            "image": image_identity,
            "filesystem": {
                "format": "ISO 9660",
                "system_id": iso.system_id,
                "volume_id": iso.volume_id,
                "application_id": iso.application_id,
                "logical_block_size": iso.logical_block_size,
                "volume_space_blocks": iso.volume_space_blocks,
                "declared_size_bytes": iso.declared_size_bytes,
                "trailing_bytes": {
                    "size_bytes": iso.trailing_size_bytes,
                    "sha256": iso.trailing_sha256,
                    "all_zero": iso.trailing_all_zero,
                },
                "descriptor_types": iso.descriptor_types,
                "supplementary_escape_sequences": iso.supplementary_escape_sequences,
                "el_torito_boot_record_present": 0 in iso.descriptor_types,
            },
            "inventory": {
                "directory_count": sum(entry.is_directory for entry in iso.entries),
                "file_count": len(file_records),
                "payload_size_bytes": sum(record["size_bytes"] for record in file_records),
                "component_counts": component_counts(file_records),
                "empty_directories": empty_directories,
                "files": file_records,
            },
            "mmain001": {
                "path": "MMAIN001.DAT",
                "sha256": files_by_path["MMAIN001.DAT"]["sha256"],
                "fields": mmain,
            },
            "families": family_reports,
            "family_invariants": family_invariants(files_by_path),
        }
        return IsoAnalysis(report, files_by_path)


def hash_zip_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> dict[str, Any]:
    try:
        with archive.open(info, "r") as stream:
            sha256, md5, size = hash_stream(stream, info.file_size)
    except (OSError, RuntimeError, zipfile.BadZipFile) as error:
        raise FirmwarePackageError(f"cannot verify ZIP member {info.filename}: {error}") from error
    return {
        "path": info.filename,
        "size_bytes": size,
        "compressed_size_bytes": info.compress_size,
        "crc32": f"{info.CRC:08x}",
        "sha256": sha256,
        "md5": md5,
    }


def analyze_transport_zip(path: Path, nested_iso: Path) -> dict[str, Any]:
    identity = hash_file(path)
    try:
        with zipfile.ZipFile(path) as archive:
            infos = sorted(
                (info for info in archive.infolist() if not info.is_dir()),
                key=lambda item: item.filename.casefold(),
            )
            records = [hash_zip_member(archive, info) for info in infos]
            iso_records = [record for record in records if record["path"].lower().endswith(".iso")]
            pdf_records = [record for record in records if record["path"].lower().endswith(".pdf")]
            digest_infos = [info for info in infos if info.filename.lower().endswith(".md5")]
            if len(iso_records) != 1 or len(pdf_records) != 1 or len(digest_infos) != 1:
                raise FirmwarePackageError("ZIP must contain one ISO, one PDF, and one MD5 file")
            digest_data = archive.read(digest_infos[0])
    except (OSError, zipfile.BadZipFile) as error:
        raise FirmwarePackageError(f"cannot inspect ZIP {path}: {error}") from error
    match = re.fullmatch(rb"\s*([0-9A-Fa-f]{32})\s+([^\r\n]+)\s*", digest_data)
    if match is None:
        raise FirmwarePackageError("unrecognized embedded MD5 file")
    reported_md5 = match.group(1).decode("ascii").lower()
    reported_name = match.group(2).decode("ascii")
    nested_identity = hash_file(nested_iso)
    iso_record = iso_records[0]
    if iso_record["sha256"] != nested_identity["sha256"]:
        raise FirmwarePackageError("extracted nested ISO does not match the ZIP member")
    if reported_md5 != iso_record["md5"]:
        raise FirmwarePackageError("embedded MD5 does not match the nested ISO")
    return {
        "archive": identity,
        "members": records,
        "embedded_digest": {
            "algorithm": "MD5",
            "reported_filename": reported_name,
            "reported_digest": reported_md5,
            "matches_iso_member": True,
        },
        "nested_iso_local_copy": nested_identity,
        "nested_iso_matches_zip_member": True,
        "accompanying_pdf": pdf_records[0],
    }


def compare_iso_sets(left: IsoAnalysis, right: IsoAnalysis) -> dict[str, Any]:
    left_paths = set(left.files_by_path)
    right_paths = set(right.files_by_path)
    common = sorted(left_paths & right_paths, key=str.casefold)
    identical = [
        path
        for path in common
        if left.files_by_path[path]["sha256"] == right.files_by_path[path]["sha256"]
    ]
    identical_set = set(identical)
    differing = [path for path in common if path not in identical_set]

    def subtree_identical(fragment: str) -> bool:
        selected_left = {
            path: left.files_by_path[path]["sha256"]
            for path in left_paths
            if fragment in path
        }
        selected_right = {
            path: right.files_by_path[path]["sha256"]
            for path in right_paths
            if fragment in path
        }
        return selected_left == selected_right

    return {
        "left_id": left.report["id"],
        "right_id": right.report["id"],
        "common_file_count": len(common),
        "byte_identical_common_file_count": len(identical),
        "differing_common_paths": differing,
        "only_in_left": sorted(left_paths - right_paths, key=str.casefold),
        "only_in_right": sorted(right_paths - left_paths, key=str.casefold),
        "component_relations": {
            "mmain001_identical": (
                left.files_by_path["MMAIN001.DAT"]["sha256"]
                == right.files_by_path["MMAIN001.DAT"]["sha256"]
            ),
            "dsp_trees_identical": subtree_identical("/DSP/"),
            "ecu_trees_identical": subtree_identical("/ECU_UP/"),
            "peripheral_payloads_identical": all(
                left.files_by_path[path]["sha256"]
                == right.files_by_path[path]["sha256"]
                for family in EXPECTED_FAMILIES
                for path in (
                    f"ZZPROG/{family}/ECU_UP/SUB_CPU/VCAN_SUB.BIN",
                    f"ZZPROG/{family}/ECU_UP/DVD_MEC/DVDMEC00.BIN",
                    f"ZZPROG/{family}/ECU_UP/BTFW/BT_E0450",
                )
            ),
            "language_trees_identical": subtree_identical("/LANG/"),
            "splash_trees_identical": subtree_identical("/SKIN/SPLASH/"),
            "skin_image_trees_identical": subtree_identical("/SKIN/IMAGE/"),
        },
    }


def load_manifest(path: Path) -> dict[str, dict[str, Any]]:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise FirmwarePackageError(f"cannot read HDD1 manifest {path}: {error}") from error
    records = report.get("files")
    if not isinstance(records, list):
        raise FirmwarePackageError("HDD1 manifest is missing files")
    output = {
        record["path"]: record
        for record in records
        if isinstance(record, dict) and isinstance(record.get("path"), str)
    }
    if len(output) != len(records):
        raise FirmwarePackageError("HDD1 manifest contains invalid or duplicate records")
    return output


def verify_owned_file(root: Path, records: dict[str, dict[str, Any]], logical: str) -> bytes:
    if logical not in records:
        raise FirmwarePackageError(f"owned manifest is missing {logical}")
    path = root / logical
    try:
        data = path.read_bytes()
    except OSError as error:
        raise FirmwarePackageError(f"cannot read owned file {path}: {error}") from error
    record = records[logical]
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != record["size_bytes"] or digest != record["sha256"]:
        raise FirmwarePackageError(f"owned file does not match manifest: {logical}")
    return data


def compare_with_owned(
    iso_sets: list[IsoAnalysis], owned_root: Path, manifest_path: Path
) -> dict[str, Any]:
    records = load_manifest(manifest_path)
    app_data = verify_owned_file(owned_root, records, "X2J/APP/APP.BIN")
    dsp_data = verify_owned_file(owned_root, records, "X2J/DSP/DSP.BIN")
    lang_data = verify_owned_file(owned_root, records, "X2J/LANG/LANGVER.DAT")
    owned_app = parse_app(app_data)
    try:
        owned_langver = lang_data.decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError("owned LANGVER.DAT is not ASCII") from error
    candidate_families = sorted(
        {
            family["family"]
            for iso in iso_sets
            for family in iso.report["families"]
        }
    )
    candidate_langvers = sorted(
        {
            family["language"]["version"]
            for iso in iso_sets
            for family in iso.report["families"]
        }
    )
    candidate_dsp_hashes = sorted(
        {
            family["dsp"]["sha256"]
            for iso in iso_sets
            for family in iso.report["families"]
        }
    )
    owned_dsp_hash = hashlib.sha256(dsp_data).hexdigest()
    owned_voice_root = owned_root / "X2J/LANG/VOICE"
    voice_directories = sorted(
        path.name for path in owned_voice_root.iterdir() if path.is_dir()
    )
    language_results = {
        value: language_versions_compatible(
            owned_app["language_pattern"].encode("ascii"), value.encode("ascii")
        )
        for value in candidate_langvers
    }
    x2e_counterparts = [
        {
            "image_id": iso.report["id"],
            "version": family["app"]["version"],
            "build_date": family["app"]["build_date"],
            "sha256": family["app"]["sha256"],
            "ui_language_markers": {
                marker: family["app"]["markers"][marker]["present"]
                for marker in ("Select Language", "English (km)", "English (mile)")
            },
            "x2j_family_rebase_projection": {
                key: family["app"]["x2j_family_rebase_projection"][key]
                for key in (
                    "source_family",
                    "target_family",
                    "input_sha256",
                    "source_token_inventory",
                    "family_token_replacement_count",
                    "identity_rebase_contract",
                    "excluded_token_count",
                    "excluded_token_categories",
                    "checksum_patch",
                    "output_sha256",
                    "verification",
                    "boundary",
                )
            },
        }
        for iso in iso_sets
        for family in iso.report["families"]
        if family["family"] == "X2E"
    ]
    owned_manifest_families = sorted(
        {
            logical.split("/", 1)[0]
            for logical in records
            if "/" in logical
            and re.fullmatch(r"[A-Z0-9]{3}", logical.split("/", 1)[0])
        }
    )
    owned_normalized_paths = {
        record["normalized_value"]
        for record in owned_app["family_bound_paths"]["unique_paths"]
    }
    owned_family_tokens = app_family_token_inventory(app_data, owned_app["family"])
    owned_identifier_records = [
        record
        for record in owned_family_tokens["records"]
        if record["category"] == "identifier"
    ]
    owned_additional_identity_semantics = (
        verify_owned_x2j_additional_identity_semantics(
            app_data,
            owned_identifier_records,
        )
    )
    transplant_candidates = []
    for iso in iso_sets:
        for family in iso.report["families"]:
            app = family["app"]
            paths = app["family_bound_paths"]
            candidate_normalized_paths = {
                record["normalized_value"] for record in paths["unique_paths"]
            }
            if app["family"] == owned_app["family"] or not paths["occurrence_count"]:
                raise FirmwarePackageError("unexpected non-foreign APP transplant candidate")
            transplant_candidates.append(
                {
                    "image_id": iso.report["id"],
                    "family": app["family"],
                    "version": app["version"],
                    "sha256": app["sha256"],
                    "required_runtime_root": f"/{app['family']}",
                    "required_device_root": f"/dev1/{app['family']}",
                    "required_package_root": f"/ZZPROG/{app['family']}",
                    "family_present_on_owned_hdd": app["family"]
                    in owned_manifest_families,
                    "family_path_occurrence_count": paths["occurrence_count"],
                    "family_path_unique_count": paths["unique_path_count"],
                    "family_path_component_roots": paths["component_roots"],
                    "normalized_path_overlap": {
                        "shared_unique_count": len(
                            owned_normalized_paths & candidate_normalized_paths
                        ),
                        "candidate_only_unique_count": len(
                            candidate_normalized_paths - owned_normalized_paths
                        ),
                        "owned_only_unique_count": len(
                            owned_normalized_paths - candidate_normalized_paths
                        ),
                    },
                    "configuration_payload_file_count": family["configuration"][
                        "payload_file_count"
                    ],
                    "configuration_directory_empty": family["configuration"][
                        "package_directory_empty"
                    ],
                    "header_only_family_relabel_sufficient": False,
                }
            )
    return {
        "owned": {
            "app": {
                "path": "X2J/APP/APP.BIN",
                "size_bytes": len(app_data),
                "sha256": hashlib.sha256(app_data).hexdigest(),
                **owned_app,
            },
            "dsp": {
                "path": "X2J/DSP/DSP.BIN",
                "size_bytes": len(dsp_data),
                "sha256": owned_dsp_hash,
                **parse_dsp(dsp_data),
            },
            "language": {
                "version": owned_langver,
                "voice_directories": voice_directories,
            },
        },
        "candidate_families": candidate_families,
        "required_family": owned_app["family"],
        "required_family_present": owned_app["family"] in candidate_families,
        "candidate_language_versions": candidate_langvers,
        "candidate_language_versions_accepted_by_owned_app": language_results,
        "candidate_dsp_hashes": candidate_dsp_hashes,
        "candidate_dsp_is_byte_identical_to_owned": candidate_dsp_hashes == [owned_dsp_hash],
        "x2e_app_counterparts": x2e_counterparts,
        "european_app_transplant_boundary": {
            "owned_manifest_families": owned_manifest_families,
            "owned_runtime_family": owned_app["family"],
            "owned_family_bound_paths": {
                key: owned_app["family_bound_paths"][key]
                for key in (
                    "occurrence_count",
                    "unique_path_count",
                    "occurrence_category_counts",
                    "unique_category_counts",
                    "component_roots",
                    "normalized_unique_path_set_sha256",
                )
            },
            "owned_family_identity_inventory": {
                "identifier_count": len(owned_identifier_records),
                "identifier_records": owned_identifier_records,
                "additional_identifier_semantics": (
                    owned_additional_identity_semantics
                ),
                "comparison_to_x2e": (
                    "The owned X2J APP has twelve family-bearing identifiers, while each "
                    "exact X2E APP has seven. Three X2E runtime consumers have "
                    "byte-identical code counterparts in X2J. X2J additionally contains "
                    "an SRAM layout migration tag, an SRAM directory diagnostic label, "
                    "one MUM SYSTEM_AREA release copy, and two Bluetooth persistent-state "
                    "schema tags. None is an APP-family or hardware selector, but the SRAM "
                    "and Bluetooth persistence contracts remain relevant to migration."
                ),
            },
            "candidate_count": len(transplant_candidates),
            "candidates": transplant_candidates,
            "configuration_observation": (
                "Every exact European package branch has an empty CNFTBL directory while "
                "its APP contains family-bound CNFTBL paths. The discs therefore rely on "
                "configuration already installed under the matching European family root."
            ),
            "header_relabel_boundary": (
                "Changing only APP header family bytes at file offset 0x110 leaves every "
                "compiled /dev1/<family>, /ZZPROG/<family>, and /<family> path unchanged. "
                "A foreign APP is not a self-contained X2J replacement without verified "
                "path rebasing or a complete matching family filesystem tree."
            ),
        },
        "direct_install_boundary": (
            "The owned APP probes /ZZPROG/X2J. Neither candidate ISO contains X2J, so these "
            "exact discs do not provide the required package branch. Passing the language-version "
            "comparison or sharing DSP bytes does not make an X1E, X2E, or X3E APP compatible."
        ),
    }


def analyze_packages(
    nissan_loading_iso: Path,
    update_zip: Path,
    nested_iso: Path,
    owned_root: Path,
    manifest_path: Path,
    staging_evidence_path: Path,
) -> dict[str, Any]:
    transport = analyze_transport_zip(update_zip, nested_iso)
    iso_sets = [
        analyze_iso("nissan-loading", nissan_loading_iso),
        analyze_iso("x2ec2001", nested_iso),
    ]
    owned_comparison = compare_with_owned(iso_sets, owned_root, manifest_path)
    return {
        "schema_version": SCHEMA_VERSION,
        "transport": transport,
        "iso_sets": [item.report for item in iso_sets],
        "cross_iso_comparison": compare_iso_sets(iso_sets[0], iso_sets[1]),
        "owned_comparison": owned_comparison,
        "early_application_recovery": build_early_application_recovery(
            iso_sets,
            staging_evidence_path,
            owned_comparison["owned"]["app"]["sha256"],
        ),
        "restart_handoff": build_restart_handoff(
            iso_sets,
            staging_evidence_path,
            owned_comparison["owned"]["app"]["sha256"],
        ),
        "startup_predicate_establishment": build_startup_predicate_establishment(
            iso_sets,
            staging_evidence_path,
            owned_comparison["owned"]["app"]["sha256"],
        ),
        "boot_mode_establishment": build_boot_mode_establishment(
            iso_sets,
            staging_evidence_path,
            owned_comparison["owned"]["app"]["sha256"],
        ),
        "candidate_family_startup_flash_commit": (
            build_candidate_family_startup_flash_commit(
                iso_sets,
                owned_comparison,
                staging_evidence_path,
            )
        ),
        "observations": [
            "Both images are runtime-readable ISO 9660 program discs without an "
            "El Torito boot record.",
            "Every acquired family uses an eight-byte all-zero ZZATTRIB.DAT and "
            "LANGVER.DAT 00000.54.",
            "DSP, ECU, language, and splash payloads are byte-identical between the two images.",
            "Every acquired family contains the same checksum-valid SUB_CPU and DVD_MEC "
            "common containers and the same two-record BTFW container. The remaining "
            "audio, display, and DTV peripheral source directories are empty.",
            "The APP, BOT, and six SKIN/IMAGE cluster files per family distinguish the images.",
            "Every BOT stores its three-byte directory family at loader comparison offset "
            "0x110dc.",
            "All six BOT images contain byte-identical reviewed APP selection and "
            "post-load normalization code.",
            "All six BOT images contain byte-identical reviewed restart vectors at offset "
            "0x30, BOOT-marker consumers, and internal reset primitives.",
            "The five reviewed APP persistence routines are byte-identical to their "
            "counterparts in all six BOT images at a single address delta. The predicate "
            "writer that no reachable APP code calls is called by the BOT component loader "
            "after the SKIN stage and after the BOT copy, and by the reviewed BOT reset path.",
            "Those three call sites are the complete reference set of the predicate writer in "
            "every acquired loader image: two aligned words hold its address, three pool loads "
            "resolve them into r1, each load is followed by an indirect call, and no direct "
            "branch reaches it. No acquired European loader sets the predicate outside USB "
            "component staging.",
            "The owned APP and all six BOT images link the same boot-mode module and system "
            "initializer at their own constant address deltas, decode the same external "
            "register once per start, and keep the result in program-local words. No loader "
            "image references an application boot-mode address, and the only loader reference "
            "to the boot-mode setter is a debug console command.",
            "The owned APP mode-1 completion handler reboots on DVD media payload 0x10 and "
            "requests eject on payload 0x20; its separate direct auto-eject condition recognizes "
            "the synthetic SAFE recovery marker 0x3030 rather than a package field.",
            "All six European APP images contain direct MFD, Nismo, lap-log, and "
            "English UI markers.",
            "All six European APP images and the owned X2J APP contain byte-identical "
            "reviewed startup BOOT and SPLASH flash-commit code. Each European APP "
            "binds that code to its own family under /dev1.",
            "The exact X2E-to-X2J APP projections rebase seven header, build, and runtime "
            "identity tokens in addition to filesystem tokens. Three shared identity "
            "consumer functions are byte-identical to owned X2J code; X2J retains five "
            "additional family-bearing identifiers without X2E counterparts.",
        ],
        "safety_boundary": [
            "The images and ZIP were read only.",
            "No optical or removable medium was written.",
            "No package was executed and no target hardware was changed.",
            "Binary identity and static markers do not establish cross-destination compatibility.",
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("nissan_loading_iso", type=Path)
    parser.add_argument("update_zip", type=Path)
    parser.add_argument("nested_iso", type=Path)
    parser.add_argument("--owned-root", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--app-update-evidence", type=Path, required=True)
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = analyze_packages(
            args.nissan_loading_iso,
            args.update_zip,
            args.nested_iso,
            args.owned_root,
            args.manifest,
            args.app_update_evidence,
        )
        if args.output:
            write_report(args.output, report)
        else:
            json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
    except (FirmwarePackageError, AppImageError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

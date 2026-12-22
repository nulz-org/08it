"""Shared constants and typed profile definitions for 08IT firmware packages."""

from __future__ import annotations

from typing import TypedDict


class X2eIdentityConsumerRef(TypedDict):
    code_file_offset: int
    identifier_file_offset: int


class OwnedX2jIdentityConsumerReference(TypedDict):
    app_sha256: str
    consumers: dict[str, X2eIdentityConsumerRef]


class OwnedX2jAdditionalIdentityProfile(TypedDict):
    id: str
    identifier_file_offset: int
    identifier_value: str
    consumed_size_bytes: int
    code_file_offset: int
    code_size_bytes: int
    code_sha256: str
    pointer_literal_offsets: tuple[int, ...]
    semantic_class: str
    direct_observation: str
    compatibility_boundary: str


X2eRuntimeConsumerSpec = tuple[str, int, int, int, tuple[int, ...], int]


class X2eIdentityRebaseProfile(TypedDict):
    version: str
    identifier_offsets: tuple[int, ...]
    runtime_consumers: tuple[X2eRuntimeConsumerSpec, ...]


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
OWNED_X2J_IDENTITY_CONSUMER_REFERENCE: OwnedX2jIdentityConsumerReference = {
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
OWNED_X2J_ADDITIONAL_IDENTITY_PROFILES: tuple[
    OwnedX2jAdditionalIdentityProfile, ...
] = (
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
X2E_IDENTITY_REBASE_PROFILES: dict[str, X2eIdentityRebaseProfile] = {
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

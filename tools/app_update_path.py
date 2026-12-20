#!/usr/bin/env python3
"""Verify the native 08IT program-update and language-compatibility path."""

from __future__ import annotations

import argparse
from functools import cmp_to_key
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __package__:
    from .app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        read_u16,
        read_u32,
        write_report,
    )
else:
    from app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        read_u16,
        read_u32,
        write_report,
    )


SCHEMA_VERSION = 32
APP_VERSION_OFFSET = 0x340
VERSION_SIZE = 8
MASK32 = 0xFFFFFFFF
SH4_PHYSICAL_MASK = 0x1FFFFFFF
APP_RESTART_VECTOR = 0xA0000030
BOT_RESTART_VECTOR_OFFSET = 0x00000030

DVD_MECHANISM_TRANSITION_MATRIX_ADDRESS = 0x096AD684
DVD_MECHANISM_TRANSITION_STATE_COUNT = 36
DVD_MECHANISM_EVENT_COUNT = 34

APP_RELEASE_FILE_OFFSET = 0x160
APP_RELEASE_TEXT_CAPACITY = 0x40
APP_RELEASE_WILDCARD = ord("*")
APP_RELEASE_SELECTOR = 0x03D9
APP_RELEASE_REQUIRED_STATUS = 7
APP_RELEASE_CANDIDATE_NEWER = 0
APP_RELEASE_INSTALLED_NEWER = 1
APP_RELEASE_EQUAL = 2

BOOT_FAMILY_OFFSET = 0x110DC
BOOT_FAMILY_SIZE = 3
NORMAL_LOADING_MODE = 0
MAGIC_LOADING_MODE = 2
INSTALLED_BOOT_FAMILY_BUFFER = 0x0A683AD4
CANDIDATE_BOOT_FAMILY_BUFFER = 0x0A683AD0

PLD_OUTER_PACKAGE_ROOT = "/ZZPROG/X2J"
PLD_SOURCE_ROOT_BUFFER = 0x0A68399C
PLD_CANDIDATE_PATH_BUFFER = 0x0A683A1C
PLD_SOURCE_DESCRIPTOR_ADDRESS = 0x0A683ABC
PLD_SOURCE_PATH_BUFFER = 0x0A683AD8
PLD_WORK_BUFFER_SIZE = 0x00200000
PLD_COMPONENT_EXECUTE_MESSAGE = 0x00CC

LOADING_JOURNAL_PATH = "/LOADING.DAT"
LOADING_JOURNAL_SIZE = 0x5C
LOADING_JOURNAL_FAMILY_SLOT_SIZE = 4
LOADING_STATUS_INIT = 0
LOADING_STATUS_LOAD = 1
LOADING_STATUS_OK = 2
LOADING_STATUS_ERROR = 3
LOADING_STATUS_SKIP = 4

ZZATTRIB_PATH = "/ZZPROG/X2J/ZZATTRIB.DAT"
APP_PACKAGE_PATH = "/ZZPROG/X2J/APP"
ZZATTRIB_MINIMUM_BYTES = 8
ZZATTRIB_FIRST_WORD_OFFSET = 0
ZZATTRIB_FIRST_WORD_SIZE = 2
ZZATTRIB_OPAQUE_TAIL_OFFSET = 2
ZZATTRIB_OPAQUE_TAIL_SIZE = 6
ZZATTRIB_SORT_VALUES = (0, 1)
ZZATTRIB_SAFE_MARKER = 0x3030
DIRECTORY_CALLBACK_MINIMUM_BYTES = 0x1C0
DIRECTORY_RECORD_CAPACITY = 20
DIRECTORY_RECORD_SIZE = 0x94
DIRECTORY_PATH_OFFSET = 0x00
DIRECTORY_PATH_MAXIMUM_CHARACTERS = 0x3F
DIRECTORY_COND1_OFFSET = 0x40
DIRECTORY_COND1_SOURCE_OFFSET = 0x10
DIRECTORY_COND1_COPY_LIMIT = 0x0F
DIRECTORY_VER_TEXT_OFFSET = 0x50
DIRECTORY_VER_TEXT_SOURCE_OFFSET = 0x60
DIRECTORY_VER_TEXT_COPY_LIMIT = 0x3F
DIRECTORY_SUM_OFFSET = 0x90
DIRECTORY_SUM_SIZE = 4
DIRECTORY_SCAN_FILE_OFFSET = 0x100
DIRECTORY_SCAN_SIZE = 0x1C0

USB_DATA_VOLUME_SLOT = 3
USB_LOGICAL_ROOT = "/x"
USB_MOUNT_DEVICE_PREFIX = "/usb"
USB_DEBUG_MARKER_PATH = "/x/UsbDebugStart.ivanaX"
USB_BOOTSTRAP_PATH = "/x/V36MFD/mfd-parameters.app.bin"
USB_CANONICAL_READY_STATUS = 2
USB_ACCEPTED_MEDIA_TYPES = (8, 9)
USB_MAXIMUM_PAYLOAD_BYTES = 708
USB_BOUNDED_READ_CAPACITY = USB_MAXIMUM_PAYLOAD_BYTES + 1
USB_STAGE1_PATH = "/x/MFD1"
USB_STAGE1_MAXIMUM_FILE_BYTES = 1407
USB_STAGE0_FIXTURE_SHA256 = (
    "3f087087e173c9beaeada267e126a15c2b2553a20191a262af9b617d70691d9d"
)

DRIVE_INFO_TYPE_NAMES = {
    0: "DVD",
    1: "legacy CF abstraction",
    2: "HDD",
    3: "USB",
}

DRIVE_INFO_RECOGNITION_STATUS_NAMES = {
    0x01: "RECOGWAY",
    0x02: "RECOGCOMP",
    0x04: "EJECTWAY",
    0x08: "CHACKING",
    0x10: "NODISC",
    0x20: "LOADINGWAY",
    0x40: "STOP",
    0x80: "RECOGRELOADWAY",
}


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class StringSpec:
    identifier: str
    category: str
    offset: int
    text: str


@dataclass(frozen=True)
class TaskSpec:
    name: str
    record_offset: int
    name_address: int
    control_address: int
    entry_address: int


@dataclass(frozen=True)
class InstalledFileSpec:
    logical_path: str
    relative_to_family: str


@dataclass(frozen=True)
class LiteralSpec:
    identifier: str
    address: int
    width: int
    expected: int


@dataclass(frozen=True)
class U32TableSpec:
    identifier: str
    address: int
    values: tuple[int, ...]


@dataclass(frozen=True)
class PldStateSpec:
    state_id: int
    identifier: str
    component_id: int | None
    role: str
    name_address: int
    name: str


@dataclass(frozen=True)
class PldModeSequenceSpec:
    mode: int
    sequence: U32TableSpec | None


@dataclass(frozen=True)
class PldMissingSourcePolicySpec:
    component_id: int
    identifier: str
    state_table: U32TableSpec
    source_region_id: str
    source_handler_address: int
    missing_result_code: int
    missing_next_substate: int
    missing_condition: str
    support_region_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class PldSourceFailureOutcomeSpec:
    component_id: int
    identifier: str
    source_handler_address: int
    condition: str
    result_code: int
    next_substate: int


@dataclass(frozen=True)
class PldControlComponentSpec:
    component_id: int
    identifier: str
    state_table: U32TableSpec
    entry_region_id: str
    entry_handler_address: int
    role: str


@dataclass(frozen=True)
class PldPathSelectorSpec:
    selector: int
    identifier: str
    case_address: int
    segments: tuple[str, ...]


@dataclass(frozen=True)
class PldPeripheralComponentSpec:
    component_id: int
    identifier: str
    path_selector: int
    constructor_region_id: str
    validator_region_id: str
    selector_byte: int
    protocol_selector: int | None
    preconditions: tuple[str, ...]
    version_policy: str
    version_gate_region_id: str | None = None


@dataclass(frozen=True)
class DeviceTransitionSpec:
    identifier: str
    call_address: int
    target_literal_address: int
    target_address: int
    selected_device: int
    selector_addresses: tuple[int, ...]


@dataclass(frozen=True)
class LoadingJournalStatusFieldSpec:
    identifier: str
    component_ids: tuple[int, ...]
    offset: int


@dataclass(frozen=True)
class StagedComponentSpec:
    identifier: str
    component_id: int
    directory: str
    active: str
    backup: str
    temporary: str


@dataclass(frozen=True)
class StagedOperationSpec:
    identifier: str
    operation: str
    source: str | None
    destination: str | None
    checksum_after_copy: bool
    error_propagated: bool


@dataclass(frozen=True)
class PldSourceBridgeComponentSpec:
    identifier: str
    state_id: int
    component_id: int
    source_kind: str
    source_directory: str | None
    destination_selector: int


@dataclass(frozen=True)
class PldFlashBridgeComponentSpec:
    identifier: str
    state_id: int
    component_id: int
    event_table: U32TableSpec
    state_table: U32TableSpec
    source_kind: str
    source_family_domain: str
    source_segments: tuple[str, ...]
    source_storage_selector: int | None


REGIONS = (
    RegionSpec(
        "root_system_task_creation",
        0x082116E4,
        80,
        "05b78d588fb971a3d2bea51aaf145a2c3b44575668d0c91dc8990801f8ee7503",
    ),
    RegionSpec(
        "system_reboot_request",
        0x082BE0E4,
        94,
        "d8f7b13d91fdfdd47e62b1bfe80c2abad81db6358f79aa78a5c8370f46f6a42a",
    ),
    RegionSpec(
        "system_ctrl_event_mapper",
        0x082CA21E,
        124,
        "6604a4a22f411f0cf6064db8980604529102fe8bcdf08297c106c60334df64f5",
    ),
    RegionSpec(
        "system_ctrl_handler_selector",
        0x082CA164,
        78,
        "da01421e8d26e6e0205c1219e396695a9962a0fe109f80c114d837537b61edea",
    ),
    RegionSpec(
        "system_ctrl_transition_dispatch",
        0x082CA400,
        154,
        "3aab6fc809204941f2bc8877d61a01bfc10a08a7b2587a61009acb1ff63de390",
    ),
    RegionSpec(
        "system_ctrl_dispatch",
        0x082CA538,
        112,
        "f42fffeaa1aeb49ef29518df97d82bd564ffde52270949d571b7c2f9274bdab2",
    ),
    RegionSpec(
        "system_power_reboot_handler",
        0x082CC124,
        120,
        "384d99e56daa2f7cd1a9228829e0463c91501157892f0a22c48173ece8c3c7c4",
    ),
    RegionSpec(
        "system_power_stage3_request",
        0x082C9C1C,
        200,
        "364033795821fabf7f8d83892e8bf6fc7c0978014cbb7a33b49c64aa6f757955",
    ),
    RegionSpec(
        "system_power_ack_tracker",
        0x082C998C,
        126,
        "7afd6f0dc503c3af9925fab41a3963b33fecd6cce01e25556fb2516eacf3ebf0",
    ),
    RegionSpec(
        "system_power_ack_handler",
        0x082CB870,
        254,
        "adf766c42cc3cf28790f011f7cf87da615d2e2dcfe615a2bdb395c0193035fd9",
    ),
    RegionSpec(
        "system_power_timeout_handler",
        0x082CB9A4,
        116,
        "ea8ed082caaa64f16aef76ba0820846126434fdf028f3480e85de903623af653",
    ),
    RegionSpec(
        "system_power_stage3_completion",
        0x082CA0F4,
        42,
        "56c71fefb79ea191471a3520eb66af75d7b4e96d4dc03657f237053ef4e9bcb5",
    ),
    RegionSpec(
        "system_ctrl_state_change_result",
        0x082CB0E6,
        18,
        "98c17b12666e965c4504a97a2f742ff5b86130362ec71cae71b3cf371e243108",
    ),
    RegionSpec(
        "system_power_shutdown_wait_entry",
        0x082CC23C,
        130,
        "24a19368d9bdc0fd1c638359f2b810d84bbd0b2c63e67c68fa651656e1be78d1",
    ),
    RegionSpec(
        "system_power_restart_entry",
        0x082CBD98,
        64,
        "11b5770b14101d3fd275c5247805cf7567833688212da4709e65063340f133fb",
    ),
    RegionSpec(
        "system_power_finalizer",
        0x082CA880,
        32,
        "2b8f9e39738102aad798fc4c36fe4b7f45ac26e5d97e3cbe51be2df35b8f01c7",
    ),
    RegionSpec(
        "system_reset_wrapper",
        0x0820BD1C,
        32,
        "d431d359b5679d23f33d992da37865a990319eac8cbf15bdb30f1167212b42cf",
    ),
    RegionSpec(
        "system_low_level_reset",
        0x080037A0,
        90,
        "ea69371048105b74a3c2d1404e649bb0a32b5295f8070830fc3d50503231460b",
    ),
    RegionSpec(
        "system_reset_prepare_wrapper",
        0x080047E0,
        22,
        "127616b28ada99d2bf4bfdc395f0f612681f59fc6e107191ebdd8347ea1cd0b2",
    ),
    RegionSpec(
        "system_reset_prepare_uncached_body",
        0x080047A0,
        40,
        "ff70198550cf09d2d37c6b03ce0cde98868f841d0fa6e33493ddb2c9b52e0eb1",
    ),
    RegionSpec(
        "system_load_ready_component_restart",
        0x082D0F94,
        20,
        "494601af6f0d76f1f7abc23ee62beebebea06cf64832a9841f2516cb90f0e8de",
    ),
    RegionSpec(
        "system_load_ready_component",
        0x082D0F7C,
        20,
        "5f8093a2cecc526f0cb6c3bf84e3012ece54b7fafd35e6ddea684f6773732bed",
    ),
    RegionSpec(
        "system_load_end_ecu",
        0x082D1078,
        72,
        "e0be6a92bf9bb03d49ed799de1a1e3ec5b4a8e0cd3f8390f941b3aa01873e8ba",
    ),
    RegionSpec(
        "peripheral_source_path_router",
        0x082D11D4,
        288,
        "f74845dd51708a500c764462ebcb6e1f1a1c7e6972e0e749db361157d34a0faa",
    ),
    RegionSpec(
        "system_load_ecu_registration_wrapper",
        0x082D105C,
        24,
        "f2a7d96b1dd0f586ebb23ff57e09de0ae1f04957abc47d6a6e544f3f1a14ab09",
    ),
    RegionSpec(
        "system_load_ecu_registration",
        0x082DDA28,
        94,
        "76bab9a61fd7f55a1d3e80eec97f086f8c030f431f5996263128e6cf877e6d7d",
    ),
    RegionSpec(
        "pld_background_record_lookup",
        0x082DDAA0,
        102,
        "fd7fb65f359b76ef070668e27806b4b658f090166a4b94286da01ad12f79c21d",
    ),
    RegionSpec(
        "pld_background_message_builder",
        0x082E6770,
        114,
        "dfaaa346bd1026c0b3444cd886e59314b7c8e3c98caf5a0c712aad42de1706b7",
    ),
    RegionSpec(
        "pld_background_ecu_initializer",
        0x082E6AF4,
        120,
        "1b48a8d9650ff3a41d5331e431dc81e2624f6367bcb21fe60584d5bf2dd4141a",
    ),
    RegionSpec(
        "pld_background_ecu_start",
        0x082E6B80,
        336,
        "1092f4c4f3d5893f4277fdbfd80aa279d63a1b4ff8b46e073d0f0bab39184e97",
    ),
    RegionSpec(
        "dvd_mechanism_dispatcher",
        0x084817FC,
        802,
        "53d6549adf6bc6df9eb4dce6a39fb6fe16f8cbc58f6b16dd3989f6df05caa8dd",
    ),
    RegionSpec(
        "dvd_mechanism_state_setter",
        0x08481BBC,
        54,
        "f6f1e826792c6d3fc14401b8f04a68ce24b4a66b1216ca91f85a207876ee4105",
    ),
    RegionSpec(
        "dvd_package_start_handler",
        0x08482800,
        80,
        "c54774f201c18b85b9175a650c842fed504b35b1b1829a4101a2e7da461673a7",
    ),
    RegionSpec(
        "dvd_package_message_selector",
        0x08489E20,
        16,
        "3c0693a7ad634e987f4b502bdf41f108c26c7a6ee5f9fb37648be7ff6f98e810",
    ),
    RegionSpec(
        "dvd_mechanism_status_mapper",
        0x0848A086,
        186,
        "cbf6124e8c0b6fcef4871c65909df310e0ebc4835f6f10c585c89f5a81e3ed0a",
    ),
    RegionSpec(
        "dvd_package_start_dispatch",
        0x0848A24E,
        24,
        "14d961a5ba2a622b07468140a5d37ef1fd9ff81124de20fe3864c410d7fa7562",
    ),
    RegionSpec(
        "dvd_mechanism_transition_matrix",
        DVD_MECHANISM_TRANSITION_MATRIX_ADDRESS,
        DVD_MECHANISM_TRANSITION_STATE_COUNT * DVD_MECHANISM_EVENT_COUNT,
        "2d870e90c6d1cc84bb6d916493083a4d37d4041a75be5a85fb69852098c2146b",
    ),
    RegionSpec(
        "dvd_completion_arming_handler",
        0x08482870,
        364,
        "11f7044dfbcc9af59bc9b582a9c9f8580389761f480c890133a9876902c3f2d4",
    ),
    RegionSpec(
        "dvd_update_start_handler",
        0x084854D0,
        188,
        "e0acb28aeb0f0d8d9a79919bcb62dd8aa092451c130bad0fe616b413bb372670",
    ),
    RegionSpec(
        "dvd_update_write_handler",
        0x084855D8,
        212,
        "ab6b8e28abf27152a6dcd76a093a87b13a40117b68919d59e89c96c4dfb0f9b6",
    ),
    RegionSpec(
        "dvd_update_retry_handler",
        0x084857C0,
        230,
        "37a7a9bacab3a65f5d252f204b7f5234e1703e657e6b1cac20a7d388039cb1da",
    ),
    RegionSpec(
        "dvd_update_source_opener",
        0x0848B74C,
        404,
        "f0460a35c25d1c158a2c8a9665dbf20d92728150744482efa5981a2481785b96",
    ),
    RegionSpec(
        "dvd_update_writer",
        0x0848BAFC,
        510,
        "863de4cd7c0768b4a8cdacebaee691aa254f8732d8e4131ed11255b9028437d3",
    ),
    RegionSpec(
        "btfw_sub_reader",
        0x0911040C,
        2796,
        "dcfcf72220eeb0c9f04fe77c784192aff04f67197077fe867c98d0ab1ffd2e16",
    ),
    RegionSpec(
        "btfw_motor_reader",
        0x09111A94,
        2724,
        "31813f69ade43fbe8aa587cdbe60c34e899827df1d6947ee145ee375410f4186",
    ),
    RegionSpec(
        "btfw_update_practice",
        0x091129C8,
        816,
        "3d3d9799a61ed8a754ebb0b9cd07e3cb4905888ae9a4411d870976a64467bdec",
    ),
    RegionSpec(
        "btfw_update_orchestrator",
        0x09112EE0,
        608,
        "283997491048abb7dee270318f283fd6e30c71853c60bdb26f2f6873ceb776e6",
    ),
    RegionSpec(
        "btfw_start_handler",
        0x091DA92C,
        234,
        "d2d3ddaac9d1e0adc259bf15ef5eb15c38e3b323b927b9a0584ea913aee4f9bc",
    ),
    RegionSpec(
        "btfw_event_dispatcher",
        0x091DABC0,
        206,
        "42e0286062bb8e5dbd9c38bb1f121752d4a8f6cf9f36112cdf6d98283f1defb6",
    ),
    RegionSpec(
        "mgr_bt_initialization",
        0x091D6DC4,
        336,
        "f2699c60dd86d9673890e8fd81e32554bda9bd20197dfd6c9fb834977e18a2d9",
    ),
    RegionSpec(
        "btfw_system_message_broker",
        0x091DDB54,
        238,
        "d82f89e0fd3fd743a2de3c6ebd9785c9942ef3eb2465f5b7c487abcd54f19908",
    ),
    RegionSpec(
        "mgr_bt_internal_message_builder",
        0x091DDCD4,
        146,
        "398c4aa7473d8a7d516834412ebc14841e0f17ffd4ff172926f8828ddc319ebc",
    ),
    RegionSpec(
        "system_load_pld_message_builder",
        0x082D15F8,
        114,
        "07fa6b33b990ed28510b094ad2c4502a80a25adf102d28b283f343e93f17b28d",
    ),
    RegionSpec(
        "system_load_mode_accessors",
        0x082D18B0,
        40,
        "84ce6a5e332d4a140fae2c8e76441321883ad52a0354b06e9efec159263e5c08",
    ),
    RegionSpec(
        "system_load_state_dispatch",
        0x082D1DA8,
        52,
        "c1c10fd17216c4c27376b66f5474afb4e1b416bb2c9b4ec681d2979e5b508cce",
    ),
    RegionSpec(
        "system_load_event_mapper",
        0x082D1DE0,
        204,
        "1508dd9d4e27e7a674d612ec57d6470f19100fe4041c50bc3eb1840667c8c822",
    ),
    RegionSpec(
        "system_load_normal_entry",
        0x082D2344,
        58,
        "e31621c5a23d6f668866ad1a00588f76438168bbadfef81c56b53e19a4631cac",
    ),
    RegionSpec(
        "system_load_dvd_media_event",
        0x082D239C,
        86,
        "fcabdc82dab56609fe36ed0d8923cd42466f7bbef814659c3ba53d82d475bbf4",
    ),
    RegionSpec(
        "system_load_drive_info_object_resolver",
        0x082D030C,
        166,
        "e8d14fdc814d9268ad58282a908476975ef445e9f764c18b2cc24814a37f1687",
    ),
    RegionSpec(
        "system_load_drive_info_change_registration",
        0x082D03D0,
        162,
        "66e8ba5486c9292671e2afad3e3221d80eb24b00c6bae1fc76f0277bf7cbf7e7",
    ),
    RegionSpec(
        "system_load_drive_info_initializer",
        0x082D067C,
        158,
        "edad6530e4b7ec134e2de03e88c596c2ee85fc2028553f81a1dba0b4fcfdb60e",
    ),
    RegionSpec(
        "drive_info_type_debug_selector",
        0x083A4D60,
        440,
        "5483ab18c82e676ced0009da25f2a05f7c811f57aa63af95d33da3e71c8a3780",
    ),
    RegionSpec(
        "drive_info_recognition_status_debug",
        0x083A4F94,
        318,
        "f95440e68d7f628dab75de7c3549244a549d4c97b0eb4d2101543a1788959149",
    ),
    RegionSpec(
        "dvd_recognition_status_writer",
        0x0847F500,
        200,
        "97f40048016e7f50790fc66a7dbee1071d84281eadab6394a56d19ebcec8b0f2",
    ),
    RegionSpec(
        "dvd_nodisc_status_producer",
        0x084800A4,
        52,
        "31d3a428f0d49112ce16532e3ab1ab9ca544908e0dbd7b9270e548af23f1da8c",
    ),
    RegionSpec(
        "dvd_loadingway_status_producer_state_9",
        0x084803F0,
        52,
        "966d2b1431fd82755c3ffb035157d7c3be35a8faf0281654f5eafaac1c9eb23d",
    ),
    RegionSpec(
        "dvd_loadingway_status_producer_state_7",
        0x08480444,
        52,
        "cf684c1a16d0f62c168b58ffeb3bdfe12a283dfc0b8a4ff511b46b85da33ca1f",
    ),
    RegionSpec(
        "system_load_recovery_check_entry",
        0x082D242E,
        36,
        "ce774a71de9c5ff801ef31a8ec0b90b2124171671d549916d1827f87c4efb485",
    ),
    RegionSpec(
        "system_load_recovery_result",
        0x082D2534,
        178,
        "b6c53f92b22159e7ae2db6e4cb161770ce4eff4169536060cbf719937cc544fc",
    ),
    RegionSpec(
        "system_load_voice_stop_entry",
        0x082D2ADC,
        46,
        "6f22b8ff390582bc1d7b1a70e855bfdabf98fb62fd7f61a8942a3b9cdce0ddfe",
    ),
    RegionSpec(
        "system_load_voice_stop_ack",
        0x082D2B94,
        30,
        "eb1d80c8f97723404e7099bd3e572f4674e836d8a01465fd293410c9ac19931a",
    ),
    RegionSpec(
        "system_load_loading_start_entry",
        0x082D2C98,
        180,
        "833e0d07668fff48522cbc333cc3c3b36904e01d0b3f15a6a940ea34ca8fdc47",
    ),
    RegionSpec(
        "system_load_ready_component_handler",
        0x082D2E54,
        50,
        "7bb69e4d38db647c6ede1147d5b8677710e5635489d68f9e708b265f9da06575",
    ),
    RegionSpec(
        "system_load_backup_request",
        0x082D2EB4,
        38,
        "6eb49225936239b1a0bb310508c3316eaaa2f41ac1205f0613ff8ade91301f1e",
    ),
    RegionSpec(
        "system_load_backup_complete",
        0x082D2F50,
        16,
        "b19786c803fe41cf87b99730286f7ac3475a865e6ad8054d643e8ce1cc5635c6",
    ),
    RegionSpec(
        "system_load_preprocess_entry",
        0x082D31AC,
        132,
        "21420a6b87af81683e5f475c6d2bbfcd1af82005e3d417294a869c4c1cb2f517",
    ),
    RegionSpec(
        "system_load_preprocess_ack",
        0x082D325C,
        120,
        "386f9982999f2b3c57d0e0893b94f1e2d53283a1a38bc7c5e539ef4fc69d5f45",
    ),
    RegionSpec(
        "system_load_preprocess_timeout",
        0x082D32EC,
        86,
        "49783d7fcb7f17777b0e268fc077295ebfacea01ff5ccff1a35d6b11348efe12",
    ),
    RegionSpec(
        "system_load_pld_request",
        0x082D3358,
        258,
        "b2376b197086b44ea9df7c914b62a0b430f3eaf7733719c60fd67c8828d16137",
    ),
    RegionSpec(
        "system_load_loading_result",
        0x082D3534,
        174,
        "654d51f342c148035d12744806dbd8c6e37546678bb36a42b8212be74845b6ce",
    ),
    RegionSpec(
        "system_load_loading_complete_entry",
        0x082D3760,
        28,
        "1a59fedae424bb50759fa098602d6f0038086995c500adaa5ac04389a263ccd5",
    ),
    RegionSpec(
        "system_load_loading_complete_media_event",
        0x082D3788,
        68,
        "65f6115ddf049f57d185986f3ac8bf8969b7a2b74d17fbb6f74ac6e6ed224adf",
    ),
    RegionSpec(
        "system_load_loading_complete_ack",
        0x082D37F8,
        86,
        "9d9b20d6de2fbcc0eeba3a3692abe549512eec6decca2a433b414d790c34429c",
    ),
    RegionSpec(
        "system_load_loading_complete_result",
        0x082D3868,
        142,
        "d977afeb9004e72d175c9a2cf58c7a663837c99ac08e19e44789c93d6c4e195f",
    ),
    RegionSpec(
        "system_load_loading_complete_timeout",
        0x082D3920,
        86,
        "9d9b20d6de2fbcc0eeba3a3692abe549512eec6decca2a433b414d790c34429c",
    ),
    RegionSpec(
        "system_load_upload_complete_entry",
        0x082D3990,
        88,
        "612e49dc37638a8fd4af7454bb5d4540c063e56e55c861e650c4cc7fe6ffe503",
    ),
    RegionSpec(
        "system_load_upload_complete_ack",
        0x082D3A00,
        20,
        "1a3c37df693e9188823adb5fd5a917941f7fb9e04f23d62462d85c7b51d526af",
    ),
    RegionSpec(
        "iom_display_eject_disc",
        0x0848B1FC,
        68,
        "c7b81cceea780562c0166169c00f4e794ed9c9ab0bb89a4e1fdce932b7e4147b",
    ),
    RegionSpec(
        "pld_completion_hmi_notification",
        0x082DE23C,
        132,
        "6a943a47714149c535d4bb4aafe11933b411e011549a862e2b4bd7d934a870c1",
    ),
    RegionSpec(
        "pld_load_request_handler",
        0x082DE8D0,
        286,
        "7ca0f7601cbba1d3fed61298587ad59b48f44a7aa1d72697ef5592d145f4dc26",
    ),
    RegionSpec(
        "hmi_program_load_confirmation",
        0x090C25A0,
        170,
        "121cb9345f1cd0c32f93d15b778e098df897ada8d840573485d9dfd24ba479ea",
    ),
    RegionSpec(
        "hmi_program_load_completion",
        0x090C267C,
        472,
        "2a39929e9e12f8af8a0a5226661b8fa3645d068bcf30c20b024078a095a3d379",
    ),
    RegionSpec(
        "sys_prgrd_loop",
        0x082DC908,
        48,
        "aa01f94b3ed415216b52852e52d829fb29a42f9731fe02e454e0d1c382299f1e",
    ),
    RegionSpec(
        "pld_mgr_loop",
        0x082D9800,
        36,
        "2af1b2e3067adb2dfffbbd838e9f77ef3a0c9e3180fed5a7e26420a08a62f5b6",
    ),
    RegionSpec(
        "pld_exe_loop",
        0x082EAA58,
        36,
        "2af1b2e3067adb2dfffbbd838e9f77ef3a0c9e3180fed5a7e26420a08a62f5b6",
    ),
    RegionSpec(
        "package_probe_primary",
        0x082D2740,
        72,
        "37195cef7d0fcdd31c6c1c06b34331940caefbf67e7999c70eee9bbde61800d6",
    ),
    RegionSpec(
        "package_probe_secondary",
        0x082D3D08,
        72,
        "1cfcc0c14fd3f016512f1626cc4ea7980a60cb85738b41837782e1538b78bb67",
    ),
    RegionSpec(
        "system_load_safe_voice_stop_ack",
        0x082D3AC4,
        30,
        "2ada08481bd7b12adec00190555230c9bb39ddebfdfc515c1cacaa3744ad1b57",
    ),
    RegionSpec(
        "system_load_safe_voice_stop_timeout",
        0x082D3AE8,
        30,
        "2ada08481bd7b12adec00190555230c9bb39ddebfdfc515c1cacaa3744ad1b57",
    ),
    RegionSpec(
        "system_load_safe_loading_start_entry",
        0x082D3B0C,
        46,
        "5305b4f2ab5158961ff9465c8bda97f23426cd03f86f17ccdb0eb803be5e4eec",
    ),
    RegionSpec(
        "system_load_safe_loading_start_ack",
        0x082D3B48,
        30,
        "4b2dace864c1d3bef231db226a610d5a94d0c2e44c093183d04df8547992a1e1",
    ),
    RegionSpec(
        "system_load_safe_loading_start_timeout",
        0x082D3B6C,
        30,
        "4b2dace864c1d3bef231db226a610d5a94d0c2e44c093183d04df8547992a1e1",
    ),
    RegionSpec(
        "system_load_safe_backup_complete",
        0x082D3B90,
        68,
        "4259aceba5c3d56c23eb745d7050bd8ccc6b817b1eb6def457a44ab384791220",
    ),
    RegionSpec(
        "system_load_safe_media_wait_entry",
        0x082D3BEC,
        48,
        "5f03f6b20a1732da62571d33581259cbf78e037d21d21eee7a061bd768aa6157",
    ),
    RegionSpec(
        "system_load_safe_media_event",
        0x082D3C2C,
        86,
        "fcabdc82dab56609fe36ed0d8923cd42466f7bbef814659c3ba53d82d475bbf4",
    ),
    RegionSpec(
        "system_recovery_check_sender",
        0x082C8984,
        46,
        "9a488aa187666137a0b26c5293ff5a7b435ae5d1f1d8d55dc668929a2be5345a",
    ),
    RegionSpec(
        "system_recovery_directory_probe",
        0x082C8C00,
        74,
        "f176d2676ee4482504c921e44241afb7c17867c614e8c0e437b4c207eb5dcc52",
    ),
    RegionSpec(
        "system_recovery_file_probe",
        0x082C8C58,
        80,
        "974536b9c9a233f0b8660a9c267214e201ba4fb9f2160dfe029e9aa4d525be81",
    ),
    RegionSpec(
        "system_recovery_classifier",
        0x082C8CB4,
        132,
        "be4919027a4ebdd0a43226cd44b6725c3bc6df749e29056dd5a9757de49496b7",
    ),
    RegionSpec(
        "attribute_field_accessors",
        0x082D1888,
        40,
        "a793eae98029c31d31872fd16b921d1ad996409b67efb2959f3feadeb1844959",
    ),
    RegionSpec(
        "directory_record_count",
        0x082D1A04,
        96,
        "498ce95d9d7bbd13ee0c2e3d4b302dc989e421741432891d9d753ae87e87232c",
    ),
    RegionSpec(
        "directory_record_delete_and_compact",
        0x082D1A64,
        176,
        "572555bb6ffb43dcb4dc370ec807920e8c25bae57b6affb1c312dcd6eda2d0b5",
    ),
    RegionSpec(
        "directory_record_address",
        0x082D1B14,
        44,
        "f16f34af00f4f23aa3725561bc460c1f73561e192914cb5a5663f329045dd143",
    ),
    RegionSpec(
        "directory_record_allocate",
        0x082D1B40,
        164,
        "a3fd40a6b660d39559f4867befe48ed0905dc9abe443fa72499e03d7bfaf8e21",
    ),
    RegionSpec(
        "directory_record_cond1_copy",
        0x082D1BE4,
        40,
        "c661b05c299be3419ffaeabf9395371edaa560c843215189ea1034c7e61f0cdb",
    ),
    RegionSpec(
        "directory_record_ver_text_copy",
        0x082D1C34,
        40,
        "e7eef4f58ada2c1a9298d9890fc2ab21483c151af17cb5d362bb23f2e3abee96",
    ),
    RegionSpec(
        "app_release_decision",
        0x082D0EB4,
        154,
        "a9f7724846ef26eb217438ec3464bf6bba12552e0d5cad7004282734696de8f7",
    ),
    RegionSpec(
        "sys_load_status_dump",
        0x082D1398,
        174,
        "62c3673fbf7095254701d903f3d072a2b0c08af519757e5fb57a82e1f5cbce78",
    ),
    RegionSpec(
        "app_file_window_request",
        0x082D175C,
        156,
        "3c8bfefb0f00c92ab1fbf309318d062f5349a7733c7634fb13a93f069d2f42b7",
    ),
    RegionSpec(
        "app_version_text_compare",
        0x082D1810,
        86,
        "81cce14994d326f35bf651847289f6be6d47253d939b5a45b290d67fa1019d31",
    ),
    RegionSpec(
        "directory_record_version_compare",
        0x082D1866,
        30,
        "c53d73f81b2997b29e13f02575d9354dda8b436ef0859bd71cf167e415a06698",
    ),
    RegionSpec(
        "directory_record_version_sort",
        0x082D1C94,
        30,
        "8b7bfc8a72d4707fad02e8a8f18d8814d04e2d77640e75605b24d776bf4a78f2",
    ),
    RegionSpec(
        "directory_record_sum_read",
        0x082D2A4C,
        120,
        "630625e12c59f29628227384689a3b680d8656fdb9ba71920a48a23f6166234b",
    ),
    RegionSpec(
        "program_version_hmi_selection_consumer",
        0x090C2030,
        176,
        "740f73b340775a90e9d3e45bd01c4268dc453c4c4fc6132d46fb93a3b0febea1",
    ),
    RegionSpec(
        "program_version_hmi_page_consumer",
        0x090C217C,
        296,
        "431617c2694a37aee8c7f85aed92aefff0b7cafcafcea5060fbb6e45e9a080ef",
    ),
    RegionSpec(
        "program_version_hmi_event_consumer",
        0x090C23A0,
        120,
        "8169f986b65ff9bd1cb9fe903deadb846a1fa6debab5dc6de90f680b619ed082",
    ),
    RegionSpec(
        "app_directory_scan",
        0x082D2808,
        228,
        "97570decb3bff2b51009caafe602ad69db2fb35b8d986ebf1088ba5a1495265b",
    ),
    RegionSpec(
        "package_entry_primary",
        0x082D28EC,
        156,
        "24af4523951f509d81aa5d46bbb03bdb4069175a0724dc11de88043613d0e6cc",
    ),
    RegionSpec(
        "package_entry_secondary",
        0x082D3E98,
        156,
        "37348d3875189eab657de15fe8508b56cf4996f547ed38f225a20efd28372a78",
    ),
    RegionSpec(
        "loading_mode_check",
        0x082DDF5C,
        416,
        "b8b695df1840b79fcb0edc1b32f3fe214b34d6cb5df9f9f03747936073d884e5",
    ),
    RegionSpec(
        "loading_family_record_writer",
        0x082DB350,
        236,
        "4239a38dc4ad56f6846a3a81d969d4cdfd959c305ba452fdc3e6abcfa0d1d21f",
    ),
    RegionSpec(
        "magic_loading_actions",
        0x082DBA04,
        96,
        "6c2b1a409a2b8e136268633dd7bdeab8b35aed971c3fa29a6bc51cde9939b6a2",
    ),
    RegionSpec(
        "pld_execute_request_sender",
        0x082DB908,
        212,
        "6dacb09243e075e760196d5ab706351cbbdd0465df00362f12d686d6fc0eb84f",
    ),
    RegionSpec(
        "pld_component_id_mapper",
        0x082DBA84,
        120,
        "2e336db710918f4578e5080b4e4cc75fdadf6d346b24e506aaa657930bb84efa",
    ),
    RegionSpec(
        "pld_source_root_setter",
        0x082DBBC8,
        22,
        "8bfce1dc2de5aeb85034491e4f8ebf46924e472b1ee9c8ba8e72a382813493fd",
    ),
    RegionSpec(
        "pld_candidate_path_setter",
        0x082DBBF8,
        22,
        "8bfce1dc2de5aeb85034491e4f8ebf46924e472b1ee9c8ba8e72a382813493fd",
    ),
    RegionSpec(
        "pld_outer_source_path_builder",
        0x082DC948,
        550,
        "dee128465ec7cef1b0d7894e6e82498b14b32d2d459dce30108d07633e4c63f2",
    ),
    RegionSpec(
        "pld_source_file_path_resolver",
        0x082DCC14,
        146,
        "96f12b58a25fd58c4b3636a097f77a5abb83f892456f4527d2c49351c02ca8e6",
    ),
    RegionSpec(
        "loading_mode_getter",
        0x082DDB14,
        14,
        "7852dc4808a0f697efc75e134688c138f5d081aaa4a938e8ce37bb496f6791af",
    ),
    RegionSpec(
        "loading_mode_setter",
        0x082DDB28,
        14,
        "23d82296c0f97cc500a09371d8199b1f4eaff33d914c1eeebf746f5badbc9e80",
    ),
    RegionSpec(
        "word_sum_accumulator",
        0x082BCDEC,
        46,
        "f1efdf5be775c73b4266905d1c4b31e556830ca8c973584e0759ba31ca97c710",
    ),
    RegionSpec(
        "descriptor_checksum",
        0x082DFD04,
        280,
        "148390eed18704c1eb1ea77eb5d227b867cabeef870cd4b67eeec265acc5fc35",
    ),
    RegionSpec(
        "post_copy_checksum",
        0x082DFE4C,
        146,
        "2914051abe10e49ae6917df92069218af3590419441831b2ce22770096b85e9b",
    ),
    RegionSpec(
        "staging_path_builder",
        0x082DCD78,
        2030,
        "de449b4dec4618510ec4eeaab1a21ce0646986de9bb13d139c22824c159cbb3e",
    ),
    RegionSpec(
        "component_type_name_selector",
        0x082DCCD0,
        142,
        "ee20950c523911719315bdfe299271e6162aaa384d7bceaf69f484cf1599d252",
    ),
    RegionSpec(
        "loading_journal_path_selector",
        0x082DD74C,
        352,
        "f17d05e07d95a7b43126cbf0ac7b2def60723b009cfa7aba173b00ac2834c8b2",
    ),
    RegionSpec(
        "loading_journal_create",
        0x082DB2E0,
        36,
        "8cee7142b0570e4bd5cb468a74fb10f0fedb24a4ed5e35d0af40917347e52079",
    ),
    RegionSpec(
        "loading_journal_remove",
        0x082DB310,
        52,
        "e69744fe26cd04153704c9d194e76d27e0ebbd30c83f10de6ede0615c65aa4f2",
    ),
    RegionSpec(
        "loading_journal_status_writer",
        0x082DB470,
        380,
        "4f9e13102b54faf32ad9692f31ce03c2839404c6c5e19633cf979fbe6dc257b0",
    ),
    RegionSpec(
        "loading_journal_debug_dump",
        0x082DB634,
        364,
        "7edebf02baa10cd94a01737f6ca44bb9a495043e2cfdb6ddff182cf67be51fcc",
    ),
    RegionSpec(
        "loading_component_result_writer",
        0x082DE302,
        146,
        "2b96abc7899ab6e3da04cae817881356255fda25c60935c44412edccd0d067cb",
    ),
    RegionSpec(
        "loading_session_initializer",
        0x082DE8D0,
        286,
        "7ca0f7601cbba1d3fed61298587ad59b48f44a7aa1d72697ef5592d145f4dc26",
    ),
    RegionSpec(
        "pld_standard_component_entry",
        0x082DE528,
        120,
        "0e721c241f6ad8c49d7105363aab1ac2cdeb68006a0c6934c83089c9a1c63ea2",
    ),
    RegionSpec(
        "pld_component_manager_dispatch",
        0x082D98E8,
        140,
        "8a9ff5fcce3323902dc4f08bcfda86bbee55f5a53029a2744f6e39220f1bd882",
    ),
    RegionSpec(
        "pld_app_dsp_xtp_state_driver",
        0x082DA388,
        96,
        "1549ef877ff3b2048aa198acc9e4a2208cfc6989bd91f9b1b37a6c301d660667",
    ),
    RegionSpec(
        "pld_flash_state_index_lookup",
        0x082DBD50,
        110,
        "f0d6e6bf6d8156662022d742c09023af7bff8fff9ad211b917eb628ac0feb308",
    ),
    RegionSpec(
        "pld_flash_state_lookup",
        0x082DBDCC,
        96,
        "37344555dd41a088d8798e25d6379f91e405ac6dd3078ee363c5a81082e8ab54",
    ),
    RegionSpec(
        "pld_flash_handler_selector",
        0x082DBE34,
        122,
        "11de6f70f76618d464561ead7f060349bddf6af0dc4f18320f2a1842a93e1ade",
    ),
    RegionSpec(
        "pld_flash_transition",
        0x082DBEBC,
        136,
        "eeff61435c96fb0f4fd47d0f523069a339f69c92e794ea7e608868759c9a7ccc",
    ),
    RegionSpec(
        "pld_flash_dispatch",
        0x082DBF5C,
        124,
        "d4de5c878ca41771c6ba1fdfdcba619908295781ce8c952c7a76b188f35dc15c",
    ),
    RegionSpec(
        "pld_navi_state_index_lookup",
        0x082DBFEC,
        110,
        "f0d6e6bf6d8156662022d742c09023af7bff8fff9ad211b917eb628ac0feb308",
    ),
    RegionSpec(
        "pld_navi_state_lookup",
        0x082DC068,
        96,
        "37344555dd41a088d8798e25d6379f91e405ac6dd3078ee363c5a81082e8ab54",
    ),
    RegionSpec(
        "pld_navi_handler_selector",
        0x082DC0D0,
        122,
        "11de6f70f76618d464561ead7f060349bddf6af0dc4f18320f2a1842a93e1ade",
    ),
    RegionSpec(
        "pld_navi_transition",
        0x082DC158,
        136,
        "d2594d6ff16b4369b2d8397e911c95845ef7e4697404260e7a9f91373fd6258f",
    ),
    RegionSpec(
        "pld_navi_dispatch",
        0x082DC1F8,
        124,
        "a3918cb0f192c9f4e66664b9a2c39383d9ae5fc548e7dd638af6f80954ff3ebc",
    ),
    RegionSpec(
        "pld_main_state_index_lookup",
        0x082DC288,
        110,
        "f0d6e6bf6d8156662022d742c09023af7bff8fff9ad211b917eb628ac0feb308",
    ),
    RegionSpec(
        "pld_main_state_lookup",
        0x082DC304,
        96,
        "37344555dd41a088d8798e25d6379f91e405ac6dd3078ee363c5a81082e8ab54",
    ),
    RegionSpec(
        "pld_main_handler_selector",
        0x082DC36C,
        122,
        "11de6f70f76618d464561ead7f060349bddf6af0dc4f18320f2a1842a93e1ade",
    ),
    RegionSpec(
        "pld_main_transition",
        0x082DC3F4,
        136,
        "fae7342fe58aa78da2fba5331b7106dc970eb90a0934b08ce09f9fb851ba650a",
    ),
    RegionSpec(
        "pld_main_dispatch",
        0x082DC494,
        124,
        "b8c1975ece6839cc94458f49eca5a85dfbe7471fd739a1d0cf13b3ab860c5341",
    ),
    RegionSpec(
        "pld_component_skip_predicate",
        0x082DE2E8,
        26,
        "fed3739d74e21117ef6e944c290482fe497f6a6ea8880875af0eedb4be57bf6d",
    ),
    RegionSpec(
        "pld_boot_source_probe",
        0x082DED2C,
        308,
        "cce1708b1d0d4015a37b1fe948b2617e8e181e29737bae8c0ddaeb541b356ac2",
    ),
    RegionSpec(
        "pld_boot_flash_decision",
        0x082DEEAC,
        162,
        "2af3bf79aba6cb92b0d3bb5089f2163b3446598eb7af11344071e7e56e96230d",
    ),
    RegionSpec(
        "pld_boot_container_checksum",
        0x082DF2B8,
        270,
        "f25e081eb7b19c666b1c5aea648ea6bc4950955eb4c272b3dd207a882e88f0b6",
    ),
    RegionSpec(
        "pld_app_dsp_xtp_source_probe",
        0x082DFB10,
        144,
        "c48acae3e3c2f344d390df0d38ee26b6e3c60e348e4ff5de765669ec8d1740f3",
    ),
    RegionSpec(
        "pld_app_dsp_xtp_validation",
        0x082DFBC0,
        66,
        "339f991e191a78649b586410479513d76b80f2186f396cb960d3dcab5896821a",
    ),
    RegionSpec(
        "pld_app_dsp_xtp_completion",
        0x082E04B4,
        38,
        "8fec80635e81bdc2e7e54f487d275c9e904452e5cae456b4ffab588771637264",
    ),
    RegionSpec(
        "pld_skin_source_probe",
        0x082E28BC,
        104,
        "96b350920185da064f8c2fc5a5312384b8cec39c7a1adc6c03c41b43cf31c14d",
    ),
    RegionSpec(
        "pld_skin_source_directory_open",
        0x082E2938,
        90,
        "341b675d024ac542ba537b073b1037d0477a0a4c923d4aa0e578b159dc2193e2",
    ),
    RegionSpec(
        "pld_skin_destination_cleanup",
        0x082E29A4,
        144,
        "642f282ba31d41d5f4c8bbdbee5c95074b308e736fbe21fd0264e5d66de7ef62",
    ),
    RegionSpec(
        "pld_skin_copy_and_promote",
        0x082E2AB0,
        154,
        "94aa8c7f780f862594e52cc7f48e756e403c18b3a18e69c663ec25167f9ce543",
    ),
    RegionSpec(
        "staging_replace_path_wrapper",
        0x082E1334,
        90,
        "264c27c26ac3aaf5babe6213ba259c64f4e6f5631afeffe534847a851f449f2e",
    ),
    RegionSpec(
        "staging_recursive_remove",
        0x082E1A64,
        112,
        "a79341fc0285e1d231806f923753bfb69aa44eb4f45137649b15249b1d30e43f",
    ),
    RegionSpec(
        "staging_directory_copy_wrapper",
        0x082E1C98,
        100,
        "92972d4468c06f6255d8854140b24605abfd04658f618d4dd131e07c607b5fa9",
    ),
    RegionSpec(
        "staging_recursive_directory_copy",
        0x082E1D08,
        424,
        "3264a9296200422d85a6f67759083ec63ce147674195e7cc41c3f7ffcd611a13",
    ),
    RegionSpec(
        "pld_config_source_probe",
        0x082E4620,
        122,
        "dfee137046cd299ea508437fd0b645208ea5d9f84f8df6db5ab5dae0dca9686c",
    ),
    RegionSpec(
        "pld_splash_source_probe",
        0x082E7050,
        378,
        "2865cf96bd2032615b7787bae34605dcc037bf81d86fb30b1b11c233d004f340",
    ),
    RegionSpec(
        "pld_splash_flash_decision",
        0x082E721C,
        130,
        "89a0ca899a9bae2fd195267dde664b73918f5f9b53d7c99ffa2838f6c59295fc",
    ),
    RegionSpec(
        "pld_ecu_source_probe",
        0x082E26B4,
        178,
        "a132864f68807f7c0f35390efbf4fb7b3c59418d2ed66a9604fce719f44c8652",
    ),
    RegionSpec(
        "pld_ecu_source_open",
        0x082E2600,
        78,
        "948f677a3fe59cee467b182972c92c02d66fdbc1df31783c2e194c3fc34070da",
    ),
    RegionSpec(
        "pld_peripheral_descriptor_file_lookup",
        0x082E4248,
        134,
        "ef53b39c827b37800c38561d77ac694036a78d196199343e5824ec6e63cce8c4",
    ),
    RegionSpec(
        "pld_peripheral_descriptor_iterator",
        0x082E42F4,
        108,
        "c79a1973c5edd6e2fd038db428825e6eb15c6fcb9d26a4e22cd8f38b8629c9f8",
    ),
    RegionSpec(
        "pld_source_file_enumerator",
        0x082E0F8C,
        314,
        "37e9c26e71167a6ab00725c00238d3e13a7fa4a929cc170b86f0de9bd83b5ab8",
    ),
    RegionSpec(
        "pld_audio_descriptor_constructor",
        0x082E312C,
        268,
        "ebc86091c118402a425aec92fe6d3518b55aeab73aa2bb59db277bcfaa4ba769",
    ),
    RegionSpec(
        "pld_dtv_descriptor_constructor",
        0x082E5080,
        210,
        "08d05e1a3976b41ab9d9b7ad3e9e4c7bf193a014405823815867e7c65760d3c6",
    ),
    RegionSpec(
        "pld_subcpu_descriptor_constructor",
        0x082E7D24,
        176,
        "09c8245c606630e51fdbefd61d87a9e786cf83978bee18c20df569d55c786d31",
    ),
    RegionSpec(
        "pld_display_descriptor_constructor",
        0x082E903C,
        188,
        "5d1a8005c4e00136ed678da857c516ea3fd5189560e6d2af03277093ed08d885",
    ),
    RegionSpec(
        "pld_audio_container_validator",
        0x082E329C,
        352,
        "1efeeea98ef1008821dd10110f1f707f321883fa813d17680aec5206cf00ee74",
    ),
    RegionSpec(
        "pld_dtv_container_validator",
        0x082E51B4,
        352,
        "a3d1597570e29678cbb3481993f2bab913c5c3260d436e7fc2c054aad3678368",
    ),
    RegionSpec(
        "pld_subcpu_container_validator",
        0x082E7E38,
        344,
        "ab526d568cfd94eb235a852fd9774ec724d187cc34b18c00ff714135ba7a7c0d",
    ),
    RegionSpec(
        "pld_display_container_validator",
        0x082E9160,
        344,
        "ab526d568cfd94eb235a852fd9774ec724d187cc34b18c00ff714135ba7a7c0d",
    ),
    RegionSpec(
        "pld_checksum_accumulator",
        0x082E4454,
        106,
        "dd75f8398248fdf7e8b6e4fbc24f5f98dbf30e6b138aba3661e7bce66233cd01",
    ),
    RegionSpec(
        "pld_checksum_validator",
        0x082E44BE,
        288,
        "8ea473ea22b8060af2fc0705311ce95c145b67a406552b00e3bc44dde1a402a3",
    ),
    RegionSpec(
        "pld_subcpu_version_gate",
        0x082E7FE4,
        200,
        "91d56649fe25c23965c086761272001d1bf4435e387840f5d2fdcc1c97b6980e",
    ),
    RegionSpec(
        "pld_display_version_gate",
        0x082E930C,
        198,
        "7e590fef0e7de2fd153d3a11be620d534c1695c81a9570507404eca52c3b3fea",
    ),
    RegionSpec(
        "pld_display_unit_id_gate",
        0x082E8FF8,
        52,
        "945b5da18a738840b78bfd9a0a495581380197c31d3eb8e2b203d040d4579124",
    ),
    RegionSpec(
        "pld_audio_version_handshake",
        0x082E39A8,
        420,
        "3c889b4289d4ade9b581bd2d8ab6ee8b6f2ef9827c875d3623fdbe14bc50814f",
    ),
    RegionSpec(
        "pld_audio_source_probe",
        0x082E3898,
        208,
        "a0029fd3ef0a0d7202870d5453a7a7d5e47bb9e171aab8b3478718ded3840cb0",
    ),
    RegionSpec(
        "pld_dtv_source_probe",
        0x082E57BC,
        204,
        "430f3af10f800fd93cf0def3869cd2515f6b0dea6cf80aaae3abc6e5c1390443",
    ),
    RegionSpec(
        "pld_subcpu_source_probe",
        0x082E84A4,
        304,
        "7eba501a6d2ae16659bbcdadea21edac7158a5ef76a8c126f64906774345f226",
    ),
    RegionSpec(
        "pld_display_source_probe",
        0x082E97CC,
        254,
        "98e035567621bb001775f0cac2784440b768e3949fdaf7061755bcfd2aec645e",
    ),
    RegionSpec(
        "pld_load_mode_control_entry",
        0x082E0C88,
        52,
        "073793f94120929e314c6383c6959a8f0ee6544675fd93d3060a48e459f9f181",
    ),
    RegionSpec(
        "pld_before_control_entry",
        0x082E0B20,
        140,
        "be3b71c3928959a12d2ff022d382aa0c6e20651047ec3bc2f5f868a4db59c68b",
    ),
    RegionSpec(
        "pld_ecu_after_control_entry",
        0x082E6324,
        94,
        "67d3416e4dec8e5cdac061cc879b578954728e8c05798c2c07a106976a1dd3b7",
    ),
    RegionSpec(
        "pld_after_control_entry",
        0x082E0BE4,
        98,
        "f03dd34bec7ec18ca0eae5dbb702a3758b8a97bd88d078a0d6914de840336474",
    ),
    RegionSpec(
        "staged_file_dispatcher",
        0x082DFF04,
        94,
        "2897350df212262cd9b4f1fc7caefb1bf037ef6f452deb85aba3fcef4ee3364d",
    ),
    RegionSpec(
        "staged_file_start_index_getter",
        0x082DFF6C,
        12,
        "c476e67730cceeb41b7754a188cfa745288205236d0f82b4db602763130b633d",
    ),
    RegionSpec(
        "staged_remove_backup",
        0x082DFF78,
        152,
        "1e9dcba114ca26388546fc7bd336576eb12e35f58c6876046b7e3380fefb6065",
    ),
    RegionSpec(
        "staged_copy_candidate_to_temporary",
        0x082E0028,
        186,
        "595a1ee1aefe2af0597a26790bd5bb7c4f89086a318de61672fc0a1ab048d405",
    ),
    RegionSpec(
        "staged_temporary_to_backup",
        0x082E010C,
        146,
        "fd9f260ce1d21c862dfbae5e75d26a5c9a3169334fd3b379824a4ebcc8646181",
    ),
    RegionSpec(
        "staged_active_to_temporary",
        0x082E01AC,
        152,
        "621e2baca045ee055fcbbe35900345c950e53f5edcd85cf34c57d4b41b0c16ca",
    ),
    RegionSpec(
        "staged_backup_to_active",
        0x082E0250,
        146,
        "7037da1646fbcc7c421c731150b5fc533cbfeaec07893499762935c885c0d546",
    ),
    RegionSpec(
        "staged_remove_old_temporary",
        0x082E02F0,
        98,
        "0b30dbd9331c9303aeee20498597b44728c785e545d9b0469b0f9ff817ad599f",
    ),
    RegionSpec(
        "staged_copy_active_to_temporary",
        0x082E035C,
        170,
        "42d373fc0a4837f31760a5b888a54846dfc05599608eb872eb6421793b2b8d8f",
    ),
    RegionSpec(
        "staged_temporary_to_backup_final",
        0x082E0414,
        146,
        "fd9f260ce1d21c862dfbae5e75d26a5c9a3169334fd3b379824a4ebcc8646181",
    ),
    RegionSpec(
        "staging_rename_wrapper",
        0x082E12DC,
        74,
        "0e6e5bac388619da1cea2d30c7bb324aae745afd12a8bfccecb4ba3daf04ff2b",
    ),
    RegionSpec(
        "staging_create_directory_wrapper",
        0x082E13A0,
        158,
        "342fcb81fd5d538bf32a8680abe130d3113f0321b958401ed4e2231cd30d92f4",
    ),
    RegionSpec(
        "staging_remove_file_wrapper",
        0x082E1884,
        158,
        "784f7c86e9978cf68b561b7cb1c811b66172c217c7070fd0e0413f5a82c64431",
    ),
    RegionSpec(
        "staging_copy_file_wrapper",
        0x082E1AE8,
        286,
        "2887a8707f10d67fe1f9eec79112ec86eb6210c8fce721a56bec8001dac39f19",
    ),
    RegionSpec(
        "language_stage",
        0x082E04FC,
        220,
        "68848551673743dc760827964833cfcbf6f475b7a22a76b37e4cbe11450e871f",
    ),
    RegionSpec(
        "language_compatibility",
        0x082E06CC,
        244,
        "b7b3235f564a1b56e02f9b86ddfc48c52e8a71f8aa4fd935bc64a6bc38828fda",
    ),
    RegionSpec(
        "language_post_copy_compare",
        0x082E07FC,
        224,
        "0d382d393f0a1a2fc35c22d72d5b280a6b90ee050baa19242cae50eed7e1d00d",
    ),
    RegionSpec(
        "pld_state_dispatcher",
        0x082EA78C,
        84,
        "7425044e49a49f98823fddd5fbfd216b7e4f5078168892f99746445b47538cad",
    ),
    RegionSpec(
        "mmain_field_decoder",
        0x08453004,
        570,
        "cd1c1ebd92eafb0ab51ae3f259261c4daf7f65d33c929796c9b01c96847cfb3b",
    ),
    RegionSpec(
        "mmain_user_validator",
        0x08453388,
        68,
        "d041c1760ed74199b1749d8f7b5f7cc3d62e6939e511284d8d64bed4a6336f2a",
    ),
    RegionSpec(
        "mmain_disc_mode_map",
        0x084533E0,
        56,
        "d06da6eb3eb175965f557f8451d3f2e27a9c80a38f632cdfe0da6f59593425d0",
    ),
    RegionSpec(
        "mmain_debug_dump",
        0x08453714,
        212,
        "67dd22dc93a91e90ef9194b23a706f432c6a3990f1afa549115a3c988bc7ff41",
    ),
    RegionSpec(
        "program_disc_state_primary",
        0x08649BF8,
        222,
        "04f927ac8cb9e904013de3030046b7dca40dad7693d3736045ef61cc75cda3ba",
    ),
    RegionSpec(
        "program_disc_read_primary",
        0x08649D10,
        118,
        "5ca4eb4bd722be61f5d75e9318b9dbe1a380d2c0bc60840c3db348855c08baf7",
    ),
    RegionSpec(
        "program_disc_state_secondary",
        0x08649FB8,
        212,
        "36f5dd333f777e0569a3e1989fa2d24351ea3157f3cfe0abbd604995107d7e9b",
    ),
    RegionSpec(
        "program_disc_read_secondary",
        0x0864A0C4,
        104,
        "70cb269bbdca1b31905d88febe4a8ec66d3a8dc5af74467cdf60d5acf20df710",
    ),
    RegionSpec(
        "package_source_initializer",
        0x082D1CC4,
        54,
        "fea0a5f36f707e5c0de664105d33bf08516d9ea03f24524121704d09934bdefe",
    ),
    RegionSpec(
        "package_current_device_getter",
        0x082D1D80,
        14,
        "36fd63a0300b42740f63aa03396ca31001088eeb9b44dcc606fa284608adc272",
    ),
    RegionSpec(
        "package_current_device_setter",
        0x082D1D94,
        16,
        "4de3fa852785398cbdd17925338fb7c4c0d77a2cf70abfe8d363819307aa0846",
    ),
    RegionSpec(
        "package_source_classifier",
        0x082D2458,
        76,
        "e6d799b521a8f32496e93a37f1762cadcb7c359a6f40292b2224ddded96faf95",
    ),
    RegionSpec(
        "boot_mode_getter",
        0x082C01C4,
        14,
        "2b84fa981115a939630b289f4361a22a361b79725cb2c2d14959a4338ef20268",
    ),
    RegionSpec(
        "boot_mode_register_decoder",
        0x082C0208,
        162,
        "4063c5a9e7c2824a57f9aed14db3d280e2914f8ca2a55f3553e071b3a61dde38",
    ),
    RegionSpec(
        "boot_stage_runtime_predicate",
        0x082BDE2C,
        66,
        "afec1ce07d4a12440619f8f884e13c5e2946596a74b0611fa3bfd78cda7216ab",
    ),
    RegionSpec(
        "boot_stage_system_mode_init",
        0x082D54D4,
        118,
        "e5da8034dcec1fb040ce8ea00abdd7d0684bfbf08db2aafcc33cabe8459cf6ce",
    ),
    RegionSpec(
        "early_boot_stage_dispatch",
        0x082D5D04,
        168,
        "3264cffee569f2a58be168d691bd1b62a4e6c6545c57ad52d02a499c68185660",
    ),
    RegionSpec(
        "boot_payload_hdd_to_flash",
        0x082D6B7E,
        244,
        "691c6320ce9403add0da48a91285b5ec0e982c09084a1c64229c5e7f02cd1c50",
    ),
    RegionSpec(
        "boot_staging_directory_scan",
        0x082D6D04,
        222,
        "7f94b1b8e07744fdc14323f6c8145ded3c23022797e2553cbd703a6d859d3c95",
    ),
    RegionSpec(
        "usb_named_boot_stage",
        0x082D71B0,
        242,
        "cbbd072324786dca20992aa0589870439765e07f0b5853ddcfa64903aa635467",
    ),
    RegionSpec(
        "boot_mode_setter",
        0x082C01D8,
        16,
        "6a098c495264faf23ea88c2b290211628ff368f9ee4f385a96c3b76e8a2a84a6",
    ),
    RegionSpec(
        "boot_stage_predicate_setter",
        0x082BDE78,
        94,
        "414a000651340e1f52e77322cc14f114ec6d61a786f3328db5492a5790c488f3",
    ),
    RegionSpec(
        "boot_stage_system_mode_getter_code",
        0x082D63D8,
        32,
        "e264570e65303af50c27a124c138b0ad73780e7e8f8a64360b3ea6d5c92abe26",
    ),
    RegionSpec(
        "boot_stage_system_mode_setter",
        0x082D6400,
        14,
        "9d8450915019514bd59effd28833a36f550f15837ae3398be2e5730519eb4fee",
    ),
    RegionSpec(
        "sram_system_block_binder",
        0x082BDFB4,
        132,
        "95a1b1345edae29f1db28d13dc57019c575449562c735c30afe37617e1b30b84",
    ),
    RegionSpec(
        "sram_region_table_registrar",
        0x082BDEE0,
        86,
        "91c29ff0cfbb05d6c9f5fa7d34c05b11046e885b76a9e39cc3d8a711147d4003",
    ),
    RegionSpec(
        "sram_region_lookup",
        0x082BDF4C,
        44,
        "22f54b8860ca40f61886a72a200114453622c79256b642ac6dda219f39c0f2ed",
    ),
    RegionSpec(
        "system_init",
        0x082BCE4C,
        194,
        "b70c7dc34cbad03e1a4e5bdd9810b14e5b916febf2f570c610c24915764f35e8",
    ),
    RegionSpec(
        "resource_directory_lookup",
        0x0820B308,
        132,
        "a553b7af6584e7af192b77f57faece487eee5654c71ede1d9750d977f26929cf",
    ),
    RegionSpec(
        "pldck_handler",
        0x082DAF74,
        122,
        "4a4b2f34facbcdcfa43e03a78a459c3cd2a228d823fba99a4939b35e913967f9",
    ),
    RegionSpec(
        "pldck_compare_selected",
        0x082DB09C,
        184,
        "24a41917e3f9c9c0ea76f94f674f186cad744cc0a77c22d683305a14877f0922",
    ),
    RegionSpec(
        "pldck_list",
        0x082DB210,
        166,
        "5e01f88fb73b1c3b4ebd334e0b6f64106f838a8867c9194143ddda4a90127e9e",
    ),
    RegionSpec(
        "pld_get_object",
        0x082E2444,
        118,
        "8e923a8c48aa8856c1ee3e760e2c1a5d18d6675ea956207c708a82cadcbdb122",
    ),
    RegionSpec(
        "data_volume_get_object",
        0x083A467C,
        58,
        "dfa92e9bc9f9092655e03d61d14bf7ef23f6facd7ff1267eaba568436bd30d57",
    ),
    RegionSpec(
        "data_volume_table_lookup",
        0x083A4CA0,
        30,
        "6c205c6e19e7857ff6c6a7dd2a562849294c88aa7448d3d61d64e8d79f83bcad",
    ),
    RegionSpec(
        "usb_mass_storage_mount",
        0x084E9580,
        596,
        "61d42af71ac3790de6ac80a5827d86fe3f24acffcbb1796c5b4183e0a3db10cc",
    ),
    RegionSpec(
        "map_update_media_objects",
        0x08D50000,
        666,
        "6aa39dfaf7f5b4560a25f6c8055272f65e711576dadfa62ce8e4625c9a3e4f31",
    ),
    RegionSpec(
        "usb_manager_initialize",
        0x089D9280,
        198,
        "40862559bc791da8c0c14d3a6363ee945adab03c049b6b9d40913343b40cdb51",
    ),
    RegionSpec(
        "usb_manager_get_data_volume",
        0x089D98CC,
        52,
        "86c2c83214ff0e31667ef70bb6957a44750bdb31a8569869719d9c3cb4e6b2eb",
    ),
    RegionSpec(
        "data_volume_read_media_type",
        0x083A4880,
        60,
        "c95ef375ce5073343b780e5b3863656eafb7aaaf1a5389c9949ff3de7c0970a1",
    ),
    RegionSpec(
        "data_volume_read_recognition_status",
        0x083A4964,
        60,
        "6aae76fa1b50c1f817b6cb4e71b8b171661032bca0bdfac30416a2235c052636",
    ),
    RegionSpec(
        "usb_stock_media_eligibility",
        0x08F42CBC,
        112,
        "68dbed824822ba4b0dc062b2b1d9ecb5d7fcdfec4ac02da2821b9aa2e6266189",
    ),
    RegionSpec(
        "usb_manager_insert_recognition",
        0x089D9920,
        360,
        "fe944bb1d5f35b6554bb1f1354a5a91d1141ad84ba92a92d6f1a7e55214d4309",
    ),
    RegionSpec(
        "usb_manager_removal",
        0x089D9B60,
        46,
        "3dd296fb08d16f6f1afdd6c5209f472edf20185144c4d28f42c1700cd1753009",
    ),
    RegionSpec(
        "usb_logical_root_attach",
        0x084E3AE8,
        72,
        "3456e94477705f48f9a017a05904d5f68a108c27f1699b8b4a6ae1bfe0e1cb42",
    ),
    RegionSpec(
        "usb_mass_storage_worker",
        0x084E9BD4,
        1870,
        "c1eb5b8dc1e629f83af56f6f9bbbd8165eb14abf87d7856651e0771e1d3c00f5",
    ),
    RegionSpec(
        "usb_debug_marker_probe",
        0x089DA0A8,
        88,
        "a759b244124b967943961e4eb1c0272825d818ab37a222f0c29404991c6f59fe",
    ),
    RegionSpec(
        "usb_manager_directory_scan",
        0x089DA790,
        944,
        "8c0cc06642e4b54af704c605869093fb54368f3c26cf6bc231e5db47a0fa2216",
    ),
    RegionSpec(
        "usb_debug_mode_start",
        0x084EF81C,
        124,
        "f6e585b5e30931f747245febc8fd98a33067ea9953dd9978bba682e9e9f142c9",
    ),
    RegionSpec(
        "app_file_metadata_wrapper",
        0x0933B0A0,
        22,
        "c45d8a2c00a3b46b4c99840d8ee282ee5261075d981664855b48e66730f2e37a",
    ),
    RegionSpec(
        "app_file_stat_wrapper",
        0x0933B0C0,
        62,
        "f3a96e46ece0b17dcd2d89349229617ff57a4cba182266ab97df0457b4d71d0b",
    ),
    RegionSpec(
        "app_file_open_wrapper",
        0x0933F560,
        20,
        "fcadde8dbb631d341ccc9b06f6a6e9454c7709df812dcf93ec93c9d0465d3ea5",
    ),
    RegionSpec(
        "app_file_close_wrapper",
        0x0933F940,
        64,
        "15ead1dad9dd8dfba25df4d9d059652d3fe2e8ebfbf85c22b85811d1975dd807",
    ),
    RegionSpec(
        "app_file_read_wrapper",
        0x0933FA40,
        80,
        "2ab65cf6ae4255e7d31a752113171981cf9294d8036fb26041938290f31a7096",
    ),
    RegionSpec(
        "stock_zero_result_eof_consumer",
        0x0933D1C0,
        130,
        "9470aa8bfe30cbb580dadb44454ffeaf4d3f1718cd83801ef2a7f389d7e5a8a7",
    ),
    RegionSpec(
        "app_file_seek_wrapper",
        0x0933FB20,
        166,
        "61c4b878ad7151f630f7b3a41eb5d6b626e4d99cd055a607f25c923a75c82515",
    ),
    RegionSpec(
        "stock_dsp_file_reader",
        0x0848CF94,
        390,
        "66bb45af853be5eaf8449d354317fd7db8200eb420ba91ac386c3be03c6a7a8e",
    ),
    RegionSpec(
        "stock_dsp_fixed_record_reader",
        0x0848D1A0,
        390,
        "d7b176fef3cc6aaf9b9e6c961d29a32eb66b1013d033f72f4d9fbc2e72451ca7",
    ),
)


TASKS = (
    TaskSpec("SYS_prgrd", 0x00210734, 0x093A6A60, 0x0CBFEBBC, 0x082DC908),
    TaskSpec("PLD_Mgr", 0x00210740, 0x093A6A6C, 0x0CBFEBC4, 0x082D9800),
    TaskSpec("PLD_Exe", 0x0021074C, 0x093A6A74, 0x0CBFED14, 0x082EAA58),
)


ROOT_SYSTEM_TASKS = (
    ("SYS_shell", 0x093A6658, 0x082C2100, 0x0CBFE488),
    ("SYS_ctrl", 0x093A6664, 0x082BE05C, 0x0CBFECD8),
)


ROOT_SYSTEM_TASK_LITERALS = (
    LiteralSpec("sys_shell_entry", 0x082118E4, 4, 0x082C2100),
    LiteralSpec("sys_shell_name", 0x082118E8, 4, 0x093A6658),
    LiteralSpec("sys_shell_control", 0x082118EC, 4, 0x0CBFE488),
    LiteralSpec("sys_ctrl_entry", 0x082118F0, 4, 0x082BE05C),
    LiteralSpec("sys_ctrl_name", 0x082118F4, 4, 0x093A6664),
    LiteralSpec("sys_ctrl_control", 0x082118F8, 4, 0x0CBFECD8),
)


SYSTEM_REBOOT_LITERALS = (
    LiteralSpec("system_reboot_send_timeout_ms", 0x082BE142, 2, 0x1388),
    LiteralSpec("system_reboot_marker_address", 0x082BE144, 4, 0xB5FFFF84),
    LiteralSpec("system_reboot_marker_word", 0x082BE148, 4, 0x544F4F42),
    LiteralSpec("system_reboot_optional_hook", 0x082BE14C, 4, 0x0D1B3C38),
    LiteralSpec("system_reboot_task_id_source", 0x082BE154, 4, 0x0936F7E0),
    LiteralSpec("system_reboot_sys_ctrl", 0x082BE158, 4, 0x0CBFECD8),
    LiteralSpec("system_reboot_message_sender", 0x082BE15C, 4, 0x08209D74),
    LiteralSpec("system_reboot_failure_release_handler", 0x082BE160, 4, 0x082BE218),
    LiteralSpec("system_reboot_failure_delay_handler", 0x082BE164, 4, 0x0820C23C),
    LiteralSpec("system_reboot_failure_reset_wrapper", 0x082BE168, 4, 0x0820BD1C),
)


SYSTEM_CTRL_DISPATCH_LITERALS = (
    LiteralSpec("system_ctrl_message_type_0091", 0x082CA29A, 2, 0x0091),
    LiteralSpec("system_ctrl_message_type_00a1", 0x082CA29C, 2, 0x00A1),
    LiteralSpec("system_ctrl_message_type_7595", 0x082CA29E, 2, 0x7595),
    LiteralSpec("system_ctrl_00a1_payload_signature", 0x082CA2A0, 4, 0x00010000),
    LiteralSpec("system_ctrl_dispatch_event_mapper", 0x082CA5A8, 4, 0x082CA21E),
    LiteralSpec("system_ctrl_dispatch_state_storage", 0x082CA5AC, 4, 0x0A6813C8),
    LiteralSpec("system_ctrl_dispatch_low_state_getter", 0x082CA5B0, 4, 0x082C98AC),
    LiteralSpec("system_ctrl_dispatch_high_state_getter", 0x082CA5B4, 4, 0x082C9900),
    LiteralSpec("system_ctrl_dispatch_handler_selector", 0x082CA5B8, 4, 0x082CA164),
    LiteralSpec("system_ctrl_dispatch_transition_handler", 0x082CA5BC, 4, 0x082CA400),
    LiteralSpec("system_ctrl_transition_invalid_state", 0x082CA49C, 4, 0x0000FFFF),
    LiteralSpec("system_ctrl_transition_low_state_getter", 0x082CA4A0, 4, 0x082C98AC),
    LiteralSpec("system_ctrl_transition_previous_state_setter", 0x082CA4A4, 4, 0x082C98EC),
    LiteralSpec("system_ctrl_transition_high_state_getter", 0x082CA4A8, 4, 0x082C9900),
    LiteralSpec("system_ctrl_transition_entry_selector", 0x082CA4AC, 4, 0x082CA164),
    LiteralSpec("system_ctrl_transition_low_state_setter", 0x082CA4C4, 4, 0x082C98C0),
)


SYSTEM_POWER_REBOOT_LITERALS = (
    LiteralSpec("system_power_reboot_handler_table_entry", 0x09627204, 4, 0x082CC124),
    LiteralSpec("system_power_reboot_caller_validator", 0x082CC1A4, 4, 0x082CB0F8),
    LiteralSpec("system_power_reboot_release_handler", 0x082CC1B0, 4, 0x082BE218),
    LiteralSpec("system_power_reboot_release_mask", 0x082CC1B4, 4, 0x00300000),
    LiteralSpec("system_power_reboot_request_handler", 0x082CC1B8, 4, 0x082C9C1C),
    LiteralSpec("system_power_reboot_deadline_setter", 0x082CC1BC, 4, 0x082CA9A0),
    LiteralSpec("system_power_reboot_deadline_ticks", 0x082CC1C0, 4, 0x00013880),
    LiteralSpec("system_power_reboot_fallback", 0x082CC1C4, 4, 0x082CA880),
)


SYSTEM_POWER_COMPLETION_LITERALS = (
    LiteralSpec("system_power_ack_tracker", 0x082CB970, 4, 0x082C998C),
    LiteralSpec("system_power_ack_stage_getter", 0x082CB974, 4, 0x082CAFD8),
    LiteralSpec("system_power_ack_group1_pending", 0x082CB978, 4, 0x082C9D00),
    LiteralSpec("system_power_ack_group1_transition", 0x082CB97C, 4, 0x082C9F90),
    LiteralSpec("system_power_ack_group2_pending", 0x082CB988, 4, 0x082C9D4C),
    LiteralSpec("system_power_ack_group2_transition", 0x082CB98C, 4, 0x082CA05C),
    LiteralSpec("system_power_ack_group3_pending", 0x082CB994, 4, 0x082C9D98),
    LiteralSpec("system_power_ack_group3_transition", 0x082CB998, 4, 0x082CA0F4),
    LiteralSpec("system_power_ack_state_change_result", 0x082CB9A0, 4, 0x082CB0E6),
    LiteralSpec("system_power_timeout_group3_pending", 0x082CBA30, 4, 0x082C9D98),
    LiteralSpec("system_power_timeout_group3_cleanup", 0x082CBA34, 4, 0x082C96E8),
    LiteralSpec("system_power_timeout_group3_transition", 0x082CBA38, 4, 0x082CA0F4),
    LiteralSpec("system_power_timeout_release_handler", 0x082CBA3C, 4, 0x082BE218),
    LiteralSpec("system_power_timeout_release_mask", 0x082CBA40, 4, 0x00700000),
    LiteralSpec("system_power_timeout_state_change_result", 0x082CBA44, 4, 0x082CB0E6),
    LiteralSpec("system_power_stage3_completion_hold_getter", 0x082CA120, 4, 0x082BE310),
    LiteralSpec("system_power_stage3_completion_release_mask", 0x082CA124, 4, 0x00400000),
    LiteralSpec("system_power_stage3_completion_release_handler", 0x082CA128, 4, 0x082BE218),
    LiteralSpec("system_power_shutdown_entry_release_mask", 0x082CC2BE, 2, 0x0100),
    LiteralSpec("system_power_shutdown_entry_hold_getter", 0x082CC2C0, 4, 0x082BE310),
    LiteralSpec("system_power_shutdown_entry_release_handler", 0x082CC2C4, 4, 0x082BE218),
    LiteralSpec("system_power_shutdown_entry_previous_state_getter", 0x082CC2C8, 4, 0x082C98D4),
    LiteralSpec("system_power_shutdown_entry_sequence", 0x082CC2CC, 4, 0x082C9DE4),
    LiteralSpec("system_power_shutdown_entry_group1_pending", 0x082CC2D0, 4, 0x082C9D00),
    LiteralSpec("system_power_shutdown_entry_group2_pending", 0x082CC2D4, 4, 0x082C9D4C),
    LiteralSpec("system_power_shutdown_entry_group3_pending", 0x082CC2D8, 4, 0x082C9D98),
    LiteralSpec("system_power_shutdown_entry_release_all_mask", 0x082CC2DC, 4, 0x00700000),
    LiteralSpec("system_power_shutdown_entry_finalizer", 0x082CC2E0, 4, 0x082CA880),
    LiteralSpec("system_power_restart_entry_release_mask", 0x082CBDD8, 2, 0x0100),
    LiteralSpec("system_power_restart_entry_deadline_ticks", 0x082CBDDA, 2, 0x4E20),
    LiteralSpec("system_power_restart_entry_hold_getter", 0x082CBDDC, 4, 0x082BE310),
    LiteralSpec("system_power_restart_entry_release_handler", 0x082CBDE0, 4, 0x082BE218),
    LiteralSpec("system_power_restart_entry_deadline_setter", 0x082CBDE4, 4, 0x082CA9A0),
    LiteralSpec("system_power_restart_entry_previous_state_getter", 0x082CBDE8, 4, 0x082C98D4),
    LiteralSpec("system_power_restart_entry_finalizer", 0x082CBDEC, 4, 0x082CA880),
    LiteralSpec("system_power_finalizer_release_handler", 0x082CA8A0, 4, 0x082BE218),
    LiteralSpec("system_power_finalizer_delay_handler", 0x082CA8A4, 4, 0x0820C23C),
    LiteralSpec("system_power_finalizer_reset_wrapper", 0x082CA8A8, 4, 0x0820BD1C),
)


SYSTEM_LOW_LEVEL_RESET_LITERALS = (
    LiteralSpec("system_reset_wrapper_optional_callback", 0x0820BD3C, 4, 0x0CBFEAD4),
    LiteralSpec("system_reset_wrapper_low_level_reset", 0x0820BD40, 4, 0x080037A0),
    LiteralSpec("system_low_level_optional_callback_owner", 0x080037FC, 4, 0x0A1CD2B8),
    LiteralSpec("system_low_level_restart_vector", 0x08003800, 4, APP_RESTART_VECTOR),
    LiteralSpec("system_low_level_prepare_wrapper", 0x08003818, 4, 0x080047E0),
    LiteralSpec("system_reset_prepare_p2_alias", 0x080047F8, 4, 0xA0000000),
    LiteralSpec("system_reset_prepare_body", 0x080047FC, 4, 0x080047A0),
    LiteralSpec("system_reset_prepare_register_count", 0x080047C8, 2, 0x0400),
    LiteralSpec("system_reset_prepare_register_base", 0x080047CC, 4, 0xF4000000),
    LiteralSpec("system_reset_prepare_control_register", 0x080047D0, 4, 0xFF00001C),
)


SYSTEM_POWER_REBOOT_CALLERS = U32TableSpec(
    "system_power_reboot_callers",
    0x09F74958,
    (0x0CBFECD8, 0x0CBFEBC4, 0x0CBFED68, 0x0CBFE488),
)


SYSTEM_CTRL_HIGH_STATE_TABLES = U32TableSpec(
    "system_ctrl_high_state_tables",
    0x09F74938,
    (0x09F748D4, 0x09F748E8, 0x09F748FC, 0x09F74910, 0x09F74924),
)


SYSTEM_CTRL_POWER_LOW_STATE_TABLES = U32TableSpec(
    "system_ctrl_power_low_state_tables",
    0x09F74924,
    (0x0962718C, 0x096271AC, 0x096271CC, 0x096271EC, 0x0962720C),
)


SYSTEM_CTRL_POWER_LOW2_HANDLERS = U32TableSpec(
    "system_ctrl_power_low2_handlers",
    0x096271CC,
    (
        0x082CBD98,
        0x082CBD3C,
        0x082CB48C,
        0x082CB48C,
        0x082CB48C,
        0x082CBDF0,
        0x082CBD78,
        0x082CBD78,
    ),
)


SYSTEM_CTRL_POWER_LOW3_HANDLERS = U32TableSpec(
    "system_ctrl_power_low3_handlers",
    0x096271EC,
    (
        0x082CBE08,
        0x082CBE84,
        0x082CB48C,
        0x082CB48C,
        0x082CBF40,
        0x082CC0A8,
        0x082CC124,
        0x082CC1C8,
    ),
)


SYSTEM_CTRL_POWER_LOW4_HANDLERS = U32TableSpec(
    "system_ctrl_power_low4_handlers",
    0x0962720C,
    (
        0x082CC23C,
        0x082CB48C,
        0x082CB48C,
        0x082CB48C,
        0x082CB870,
        0x082CB9A4,
        0x082CB48C,
        0x082CB48C,
    ),
)


SYS_LOAD_STATE_HANDLERS = U32TableSpec(
    "system_load_state_handlers",
    0x09F74994,
    (
        0,
        0x09628E64,
        0x09628EA8,
        0x09628EEC,
        0x09628F30,
        0x09628F74,
        0x09628FB8,
        0x09628FFC,
        0x09629040,
        0x09629084,
        0x096290C8,
        0x0962910C,
        0x09629150,
        0x09629194,
        0x096291D8,
        0x0962921C,
        0x09629260,
        0x096292A4,
        0x096292E8,
        0x0962932C,
        0x09629370,
        0x096293B4,
    ),
)


SYS_LOAD_NORMAL_TABLE = U32TableSpec(
    "system_load_normal_events",
    0x09628E64,
    (
        0x082D2344,
        0x082D239C,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2420,
        0x082D21B0,
        0x082D21BC,
        0x082D21B0,
        0x082D2298,
        0x082D21B0,
        0x082D21B0,
    ),
)


SYS_LOAD_FILE_READING_TABLE = U32TableSpec(
    "system_load_file_reading_events",
    0x09628EEC,
    (
        0x082D2740,
        0x082D279C,
        0x082D21B0,
        0x082D21B0,
        0x082D2808,
        0x082D28EC,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D21B0,
    ),
)


SYS_LOAD_PROGRAM_SUM_TABLE = U32TableSpec(
    "system_load_program_sum_events",
    0x09628F30,
    (
        0x082D2988,
        0x082D29E0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2A4C,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D21B0,
    ),
)


SYS_LOAD_VOICE_STOP_TABLE = U32TableSpec(
    "system_load_voice_stop_events",
    0x09628F74,
    (
        0x082D2ADC,
        0x082D2B18,
        0x082D2B94,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D2BB8,
    ),
)


SYS_LOAD_LOADING_START_TABLE = U32TableSpec(
    "system_load_loading_start_events",
    0x09628FFC,
    (
        0x082D2C98,
        0x082D2D6C,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2DE8,
        0x082D2E54,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D2E90,
    ),
)


SYS_LOAD_BACKUP_TABLE = U32TableSpec(
    "system_load_backup_events",
    0x09629040,
    (
        0x082D2EB4,
        0x082D2EE4,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2F50,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D21B0,
    ),
)


SYS_LOAD_PREPROCESS_TABLE = U32TableSpec(
    "system_load_preprocess_events",
    0x0962910C,
    (
        0x082D31AC,
        0x082D3250,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D21B0,
        0x082D2304,
        0x082D325C,
        0x082D32EC,
    ),
)


SYS_LOAD_OPERATOR_TABLES = (
    SYS_LOAD_NORMAL_TABLE,
    SYS_LOAD_FILE_READING_TABLE,
    SYS_LOAD_PROGRAM_SUM_TABLE,
    SYS_LOAD_VOICE_STOP_TABLE,
    SYS_LOAD_LOADING_START_TABLE,
    SYS_LOAD_BACKUP_TABLE,
    SYS_LOAD_PREPROCESS_TABLE,
)


SYS_LOAD_STATE_NAMES = (
    (0x09629790, "DSYS_LOAD_FNCSTS_INIT"),
    (0x09629778, "DSYS_LOAD_FNCSTS_NORMAL"),
    (0x09629754, "DSYS_LOAD_FNCSTS_LOAD_MODE_CHECK"),
    (0x09629734, "DSYS_LOAD_FNCSTS_FILE_READING"),
    (0x09629710, "DSYS_LOAD_FNCSTS_PRG_SUM_READING"),
    (0x096296EC, "DSYS_LOAD_FNCSTS_VOICE_STOP_WAIT"),
    (0x096296C8, "DSYS_LOAD_FNCSTS_VOICE_RESTART_WAIT"),
    (0x096296A4, "DSYS_LOAD_FNCSTS_LOADING_START_WAIT"),
    (0x09629688, "DSYS_LOAD_FNCSTS_BKUP_WAIT"),
    (0x09629660, "DSYS_LOAD_FNCSTS_BKUP_WAIT_MEDIA_EJECT"),
    (0x09629638, "DSYS_LOAD_FNCSTS_BKUP_COMP_MEDIA_EJECT"),
    (0x09629614, "DSYS_LOAD_FNCSTS_LOADING_PREPROC"),
    (0x096295F8, "DSYS_LOAD_FNCSTS_LOADING"),
    (0x096295D0, "DSYS_LOAD_FNCSTS_LOADING_MEDIA_EJECT"),
    (0x096295B0, "DSYS_LOAD_FNCSTS_LOADING_COMP"),
    (0x0962958C, "DSYS_LOAD_FNCSTS_UPLOAD_COMP_WAIT"),
    (0x09629564, "DSYS_LOAD_FNCSTS_SAFE_VOICE_STOP_WAIT"),
    (0x09629538, "DSYS_LOAD_FNCSTS_SAFE_LOADING_START_WAIT"),
    (0x09629518, "DSYS_LOAD_FNCSTS_SAFE_BKUP_WAIT"),
    (0x096294F4, "DSYS_LOAD_FNCSTS_SAFE_MEDIA_IN_WAIT"),
    (0x096294D0, "DSYS_LOAD_FNCSTS_SAFE_FILE_READING"),
    (0x096294A8, "DSYS_LOAD_FNCSTS_SAFE_PRG_SUM_READING"),
)
SYS_LOAD_STATE_NAME_TABLE_ADDRESS = 0x096293FC


SYS_LOAD_LOADING_TABLE = U32TableSpec(
    "system_load_loading_events",
    0x09629150,
    (
        0x082D3358,
        0x082D34B8,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D3524,
        0x082D3534,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D21B0,
    ),
)


SYS_LOAD_LOADING_MEDIA_EJECT_TABLE = U32TableSpec(
    "system_load_loading_media_eject_events",
    0x09629194,
    (
        0x082D3614,
        0x082D3660,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D36DC,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D21B0,
    ),
)


SYS_LOAD_LOADING_COMPLETE_TABLE = U32TableSpec(
    "system_load_loading_complete_events",
    0x096291D8,
    (
        0x082D3760,
        0x082D3788,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D37F8,
        0x082D3868,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D3920,
    ),
)


SYS_LOAD_UPLOAD_COMPLETE_TABLE = U32TableSpec(
    "system_load_upload_complete_events",
    0x0962921C,
    (
        0x082D3990,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D3A00,
        0x082D2304,
        0x082D21B0,
        0x082D21B0,
    ),
)


SYS_LOAD_SAFE_VOICE_STOP_TABLE = U32TableSpec(
    "system_load_safe_voice_stop_events",
    0x09629260,
    (
        0x082D2ADC,
        0x082D3A18,
        0x082D3AC4,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2214,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D3AE8,
    ),
)


SYS_LOAD_SAFE_LOADING_START_TABLE = U32TableSpec(
    "system_load_safe_loading_start_events",
    0x096292A4,
    (
        0x082D3B0C,
        0x082D3A18,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D3B48,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2214,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D3B6C,
    ),
)


SYS_LOAD_SAFE_BACKUP_TABLE = U32TableSpec(
    "system_load_safe_backup_events",
    0x096292E8,
    (
        0x082D2EB4,
        0x082D3A18,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D3B90,
        0x082D21B0,
        0x082D21B0,
        0x082D2214,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D21B0,
    ),
)


SYS_LOAD_SAFE_MEDIA_WAIT_TABLE = U32TableSpec(
    "system_load_safe_media_wait_events",
    0x0962932C,
    (
        0x082D3BEC,
        0x082D3C2C,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D3CB0,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D21B0,
    ),
)


SYS_LOAD_SAFE_FILE_READING_TABLE = U32TableSpec(
    "system_load_safe_file_reading_events",
    0x09629370,
    (
        0x082D3D08,
        0x082D3D64,
        0x082D21B0,
        0x082D21B0,
        0x082D3DD0,
        0x082D3E98,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D21B0,
    ),
)


SYS_LOAD_SAFE_PROGRAM_SUM_TABLE = U32TableSpec(
    "system_load_safe_program_sum_events",
    0x096293B4,
    (
        0x082D3F34,
        0x082D3D64,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D3F8C,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D21B0,
        0x082D2264,
        0x082D21B0,
        0x082D2304,
        0x082D21B0,
        0x082D21B0,
    ),
)


SYS_LOAD_SAFE_TABLES = (
    SYS_LOAD_SAFE_VOICE_STOP_TABLE,
    SYS_LOAD_SAFE_LOADING_START_TABLE,
    SYS_LOAD_SAFE_BACKUP_TABLE,
    SYS_LOAD_SAFE_MEDIA_WAIT_TABLE,
    SYS_LOAD_SAFE_FILE_READING_TABLE,
    SYS_LOAD_SAFE_PROGRAM_SUM_TABLE,
)


SYS_LOAD_RESTART_LITERALS = (
    LiteralSpec("system_load_completion_timeout_ms", 0x082D377C, 2, 0x1388),
    LiteralSpec("system_load_result_attribute_getter", 0x082D3608, 4, 0x082D1888),
    LiteralSpec("system_load_result_source_getter", 0x082D360C, 4, 0x082D1D80),
    LiteralSpec("system_load_result_disc_eject", 0x082D3610, 4, 0x0848B1FC),
    LiteralSpec("system_load_completion_media_source_getter", 0x082D37EC, 4, 0x082D1D80),
    LiteralSpec("system_load_completion_media_disc_eject", 0x082D37F0, 4, 0x0848B1FC),
    LiteralSpec("system_load_completion_media_reboot", 0x082D37F4, 4, 0x082BE0E4),
    LiteralSpec("iom_display_eject_command_type", 0x0848B240, 2, 0x04DA),
    LiteralSpec("iom_display_eject_command_subtype", 0x0848B242, 2, 0x1008),
    LiteralSpec("iom_display_eject_destination", 0x0848B24C, 4, 0x0CBFECC4),
    LiteralSpec("iom_display_eject_sender", 0x0848B250, 4, 0x08209D74),
    LiteralSpec("hmi_ready_component_restart_target", 0x090C287C, 4, 0x082D0F94),
)


SYS_LOAD_DRIVE_INFO_LITERALS = (
    LiteralSpec("drive_info_change_register_dvd_call", 0x082D071C, 4, 0x082D03D0),
    LiteralSpec("drive_info_data_register_dvd_call", 0x082D0720, 4, 0x082D04A0),
    LiteralSpec("drive_info_obstacle_register_dvd_call", 0x082D0724, 4, 0x082D056C),
    LiteralSpec("drive_info_change_dvd_type_instruction", 0x082D068E, 2, 0xE400),
    LiteralSpec("drive_info_data_dvd_type_instruction", 0x082D0694, 2, 0xE400),
    LiteralSpec("drive_info_obstacle_dvd_type_instruction", 0x082D069A, 2, 0xE400),
    LiteralSpec("drive_info_change_cf_type_instruction", 0x082D069E, 2, 0xE401),
    LiteralSpec("drive_info_data_cf_type_instruction", 0x082D06A2, 2, 0xE401),
    LiteralSpec("drive_info_obstacle_cf_type_instruction", 0x082D06A6, 2, 0xE401),
    LiteralSpec("drive_info_event_destination", 0x082D0480, 4, 0x0CBFECD8),
    LiteralSpec("drive_info_event_parameter_builder", 0x082D0484, 4, 0x0836B19E),
    LiteralSpec("drive_info_dvd_change_event_parameter_instruction", 0x082D0404, 2, 0xE601),
    LiteralSpec("drive_info_cf_change_event_parameter_instruction", 0x082D040C, 2, 0xE611),
    LiteralSpec("drive_info_change_mask_instruction", 0x082D041C, 2, 0xE536),
    LiteralSpec("drive_info_change_event_setter", 0x082D0490, 4, 0x083A4A48),
    LiteralSpec("drive_info_type_dvd_text", 0x083A4F2C, 4, 0x0966B424),
    LiteralSpec("drive_info_type_cf_text", 0x083A4F30, 4, 0x0966B438),
    LiteralSpec("drive_info_type_hdd_text", 0x083A4F34, 4, 0x0966B44C),
    LiteralSpec("drive_info_type_usb_text", 0x083A4F38, 4, 0x0966B460),
    LiteralSpec("drive_info_status_text_base", 0x083A50E0, 4, 0x0966B474),
    LiteralSpec("dvd_recognition_status_table", 0x0847F5DC, 4, 0x09F7F1B0),
    LiteralSpec("dvd_recognition_status_object_writer", 0x0847F5E0, 4, 0x083A47BC),
    LiteralSpec("dvd_nodisc_status_index_instruction", 0x084800AE, 2, 0xE405),
    LiteralSpec("dvd_loadingway_state_9_status_index_instruction", 0x084803FA, 2, 0xE406),
    LiteralSpec("dvd_loadingway_state_7_status_index_instruction", 0x0848044E, 2, 0xE406),
)


DEDICATED_PERIPHERAL_UPDATE_LITERALS = (
    LiteralSpec("system_load_end_ecu_message_type", 0x082D10C0, 2, 0x00DC),
    LiteralSpec("system_load_end_ecu_destination", 0x082D10C8, 4, 0x0CBFED14),
    LiteralSpec("system_load_end_ecu_sender", 0x082D10CC, 4, 0x08209D74),
    LiteralSpec("system_load_ecu_registration_target", 0x082D1074, 4, 0x082DDA28),
    LiteralSpec("peripheral_source_path_builder", 0x082D1318, 4, 0x082DCD78),
    LiteralSpec("system_load_ecu_default_record_table", 0x082DDA98, 4, 0x09F74ABC),
    LiteralSpec("system_load_ecu_alternate_record_table", 0x082DDA9C, 4, 0x09F74ACC),
    LiteralSpec("pld_background_record_lookup", 0x082E6CD4, 4, 0x082DDAA0),
    LiteralSpec("pld_background_source_preparer", 0x082E6CD8, 4, 0x082E6864),
    LiteralSpec("pld_background_message_builder", 0x082E6CDC, 4, 0x082E6770),
    LiteralSpec("pld_background_message_type_instruction", 0x082E6BFC, 2, 0xE56D),
    LiteralSpec("pld_background_message_sender", 0x082E67E8, 4, 0x08209D74),
    LiteralSpec("dvd_source_opener_path_router", 0x0848B900, 4, 0x082D11D4),
    LiteralSpec("btfw_sub_reader_path_router", 0x091105AC, 4, 0x082D11D4),
    LiteralSpec("btfw_motor_reader_path_router", 0x09111C70, 4, 0x082D11D4),
    LiteralSpec("dvd_dispatch_handler_pool", 0x08481B88, 4, 0x09F7F2E0),
    LiteralSpec("dvd_dispatch_transition_matrix", 0x08481B8C, 4, 0x096AD684),
    LiteralSpec("dvd_state_storage", 0x08481BF4, 4, 0x0D3AA550),
    LiteralSpec("dvd_package_start_handler_pool_entry", 0x09F7F308, 4, 0x08482800),
    LiteralSpec("dvd_completion_arming_handler_pool_entry", 0x09F7F30C, 4, 0x08482870),
    LiteralSpec("dvd_start_handler_pool_entry", 0x09F7F394, 4, 0x084854D0),
    LiteralSpec("dvd_write_handler_pool_entry", 0x09F7F398, 4, 0x084855D8),
    LiteralSpec("dvd_retry_handler_pool_entry", 0x09F7F3A0, 4, 0x084857C0),
    LiteralSpec("dvd_state_1_event_12_handler_index", 0x096AD6B2, 1, 0x0A),
    LiteralSpec("dvd_state_1_event_14_handler_index", 0x096AD6B4, 1, 0x0B),
    LiteralSpec("dvd_state_32_event_3_handler_index", 0x096ADAC7, 1, 0x2D),
    LiteralSpec("dvd_state_34_event_13_handler_index", 0x096ADB15, 1, 0x2E),
    LiteralSpec("dvd_state_35_event_14_handler_index", 0x096ADB38, 1, 0x0B),
    LiteralSpec("dvd_state_35_event_19_handler_index", 0x096ADB3D, 1, 0x30),
    LiteralSpec("dvd_package_message_type_instruction", 0x08489E24, 2, 0x886D),
    LiteralSpec("dvd_package_dispatch_raw_event", 0x0848A2DA, 2, 0x100C),
    LiteralSpec("dvd_package_dispatch_target", 0x0848A2E8, 4, 0x084817FC),
    LiteralSpec("dvd_event_12_instruction", 0x08481934, 2, 0xE80C),
    LiteralSpec("dvd_event_14_instruction", 0x0848194C, 2, 0xE80E),
    LiteralSpec("dvd_event_mapper_100b_pivot", 0x084819B6, 2, 0x100B),
    LiteralSpec("dvd_event_mapper_100d_pivot", 0x084819B8, 2, 0x100D),
    LiteralSpec("dvd_package_start_flag", 0x0848285C, 4, 0x0D3AA440),
    LiteralSpec("dvd_package_start_state_setter", 0x0848286C, 4, 0x08481BBC),
    LiteralSpec("dvd_package_start_state_instruction", 0x08482842, 2, 0xE420),
    LiteralSpec("dvd_mechanism_status_message_type", 0x08489F74, 2, 0x04D3),
    LiteralSpec("dvd_status_d002", 0x0848A1B0, 4, 0x0000D002),
    LiteralSpec("dvd_status_d002_raw_event", 0x0848A16E, 2, 0x1003),
    LiteralSpec("dvd_status_d007", 0x0848A1BC, 4, 0x0000D007),
    LiteralSpec("dvd_status_d007_raw_event", 0x0848A172, 2, 0x100D),
    LiteralSpec("dvd_status_d008", 0x0848A1C0, 4, 0x0000D008),
    LiteralSpec("dvd_status_d008_raw_event", 0x0848A174, 2, 0x100E),
    LiteralSpec("dvd_status_dispatch_target", 0x0848A18C, 4, 0x084817FC),
    LiteralSpec("dvd_write_completion_state_instruction", 0x0848569C, 2, 0xE423),
    LiteralSpec("dvd_write_completion_state_setter", 0x084856F8, 4, 0x08481BBC),
    LiteralSpec("dvd_start_handler_source_opener", 0x084855A4, 4, 0x0848B74C),
    LiteralSpec("dvd_write_handler_writer", 0x084856DC, 4, 0x0848BAFC),
    LiteralSpec("dvd_completion_arming_flag", 0x08482A10, 4, 0x0D3AA43C),
    LiteralSpec("dvd_success_completion_flag", 0x08487394, 4, 0x0D3AA43C),
    LiteralSpec("dvd_success_sys_load_completion", 0x08487398, 4, 0x082D1078),
    LiteralSpec("dvd_retry_sys_load_completion", 0x084858FC, 4, 0x082D1078),
    LiteralSpec("btfw_dispatch_table", 0x091DACAC, 4, 0x09EF61F4),
    LiteralSpec("btfw_status_0_event_22_handler", 0x09EF624C, 4, 0x091DA92C),
    LiteralSpec("btfw_status_1_event_22_handler", 0x09EF62BC, 4, 0x091DA92C),
    LiteralSpec("btfw_start_handler_orchestrator", 0x091DAA30, 4, 0x09112EE0),
    LiteralSpec("btfw_start_handler_completion", 0x091DAA44, 4, 0x082D1078),
    LiteralSpec("btfw_orchestrator_practice", 0x09113110, 4, 0x091129C8),
    LiteralSpec("btfw_practice_sub_reader", 0x09112D30, 4, 0x0911040C),
    LiteralSpec("btfw_practice_motor_reader", 0x09112D54, 4, 0x09111A94),
    LiteralSpec("btfw_initialization_control_storage", 0x091D6F88, 4, 0x0CBFEB44),
    LiteralSpec("btfw_initialization_registration_wrapper", 0x091D6F8C, 4, 0x082D105C),
    LiteralSpec("btfw_initialization_record_index_instruction", 0x091D6EEE, 2, 0xE501),
    LiteralSpec("btfw_package_message_type_instruction", 0x091DDB56, 2, 0x886D),
    LiteralSpec("btfw_package_branch_predicate", 0x091DDC94, 4, 0x091D6CE8),
    LiteralSpec("btfw_internal_message_builder", 0x091DDC88, 4, 0x091DDCD4),
    LiteralSpec("btfw_internal_event_type", 0x091DDC60, 2, 0x04C7),
    LiteralSpec("btfw_internal_event_index_instruction", 0x091DDB7E, 2, 0xE516),
    LiteralSpec("btfw_package_bypass_completion", 0x091DDC98, 4, 0x082D1078),
    LiteralSpec("btfw_internal_dispatch_class_mask", 0x091DDC9C, 4, 0x0000F000),
    LiteralSpec("btfw_zero_class_dispatcher", 0x091DDCB0, 4, 0x091DABC0),
    LiteralSpec("btfw_internal_message_sender", 0x091DDD6C, 4, 0x08209F2C),
)


SYS_LOAD_OPERATOR_LITERALS = (
    LiteralSpec("system_load_mode_getter_storage_base", 0x082D18C0, 4, 0x0A6825E0),
    LiteralSpec("system_load_mode_setter_storage_base", 0x082D18D4, 4, 0x0A6825E0),
    LiteralSpec("normal_entry_mode_setter", 0x082D2388, 4, 0x082D18C4),
    LiteralSpec("normal_entry_mode_one_instruction", 0x082D235A, 2, 0xE401),
    LiteralSpec("normal_entry_source_setter", 0x082D2398, 4, 0x082D1D94),
    LiteralSpec("normal_entry_source_seven_instruction", 0x082D2372, 2, 0xE407),
    LiteralSpec("dvd_media_validator", 0x082D2418, 4, 0x083A48C4),
    LiteralSpec("dvd_media_source_setter", 0x082D241C, 4, 0x082D1D94),
    LiteralSpec("dvd_media_source_six_instruction", 0x082D23FA, 2, 0xE406),
    LiteralSpec("hmi_load_action_four_instruction", 0x090C25B4, 2, 0x8804),
    LiteralSpec("hmi_ready_component_target", 0x090C2678, 4, 0x082D0F7C),
    LiteralSpec("ready_component_sender", 0x082D0F90, 4, 0x082D1488),
    LiteralSpec("backup_request_type", 0x082D2EDA, 2, 0x008C),
    LiteralSpec("backup_request_destination", 0x082D2EDC, 4, 0x0CBFECD8),
    LiteralSpec("preprocess_notification_type", 0x082D3230, 2, 0x00A8),
    LiteralSpec("preprocess_timeout_ms", 0x082D3232, 2, 0x2710),
    LiteralSpec("pld_request_buffer_size", 0x082D3468, 2, 0x0104),
    LiteralSpec("pld_request_type", 0x082D346A, 2, 0x00C8),
    LiteralSpec("pld_alternate_request_type", 0x082D346C, 2, 0x00CA),
    LiteralSpec("pld_request_selected_record_getter", 0x082D3478, 4, 0x082D18D8),
    LiteralSpec("pld_request_record_address_getter", 0x082D347C, 4, 0x082D1B14),
    LiteralSpec("pld_request_mode_getter", 0x082D3480, 4, 0x082D18B0),
    LiteralSpec("pld_request_path_buffer", 0x082D3488, 4, 0x0A6824DC),
    LiteralSpec("pld_request_default_path", 0x082D34A8, 4, 0x09629A90),
    LiteralSpec("pld_request_destination", 0x082D34AC, 4, 0x0CBFEBC4),
    LiteralSpec("pld_request_message_builder", 0x082D34B0, 4, 0x082D15F8),
    LiteralSpec("pld_load_mode_setter", 0x082DEA34, 4, 0x082DDB28),
    LiteralSpec("pld_load_request_handler_table_entry", 0x0962BF5C, 4, 0x082DE8D0),
    LiteralSpec("recovery_check_message_type", 0x082C89B2, 2, 0x00A5),
    LiteralSpec("recovery_check_destination", 0x082C89BC, 4, 0x0CBFEBBC),
    LiteralSpec("recovery_result_message_type", 0x082C8D38, 2, 0x00A5),
    LiteralSpec("recovery_result_destination", 0x082C8D4C, 4, 0x0CBFECD8),
    LiteralSpec("recovery_path_selector", 0x082C8D3C, 4, 0x082DD74C),
    LiteralSpec("recovery_file_probe", 0x082C8D40, 4, 0x082C8C58),
    LiteralSpec("recovery_directory_probe", 0x082C8D44, 4, 0x082C8C00),
)


SYS_LOAD_OPERATOR_REFERENCE_WORDS = (
    (
        "system_load_mode_getter_word_occurrences",
        0x082D18B0,
        (
            0x082D21AC,
            0x082D24B8,
            0x082D2D54,
            0x082D3480,
            0x082D35E8,
            0x082D3784,
            0x082D385C,
            0x082D38FC,
            0x082D3984,
            0x082D3BE8,
        ),
    ),
    (
        "system_load_mode_setter_word_occurrences",
        0x082D18C4,
        (0x082D1D00, 0x082D2388, 0x082D2600),
    ),
    (
        "system_load_source_initializer_word_occurrences",
        0x082D1CC4,
        (
            0x082D2210,
            0x082D2260,
            0x082D22FC,
            0x082D2608,
            0x082D2690,
            0x082D2730,
            0x082D3D04,
        ),
    ),
    (
        "hmi_ready_component_word_occurrences",
        0x082D0F7C,
        (0x090C2678,),
    ),
    (
        "pld_message_builder_word_occurrences",
        0x082D15F8,
        (0x082D34B0,),
    ),
    (
        "pld_load_request_handler_word_occurrences",
        0x082DE8D0,
        (0x0962BF5C,),
    ),
)


INSTALLED_FILES = (
    InstalledFileSpec("X2J/APP/APP.BIN", "APP/APP.BIN"),
    InstalledFileSpec("X2J/APP/APP.BAK", "APP/APP.BAK"),
    InstalledFileSpec("X2J/DSP/DSP.BIN", "DSP/DSP.BIN"),
    InstalledFileSpec("X2J/DSP/DSP.BAK", "DSP/DSP.BAK"),
    InstalledFileSpec("X2J/LANG/LANGVER.DAT", "LANG/LANGVER.DAT"),
)


PACKAGE_METADATA_LITERALS = (
    LiteralSpec("attribute_state_base_getter", 0x082D1898, 4, 0x0A6825E0),
    LiteralSpec("attribute_state_base_setter", 0x082D18AC, 4, 0x0A6825E0),
    LiteralSpec("record_count_stride", 0x082D1A56, 2, DIRECTORY_RECORD_SIZE),
    LiteralSpec("record_count_base", 0x082D1A58, 4, 0x0A682618),
    LiteralSpec("record_compaction_stride", 0x082D1AFA, 2, DIRECTORY_RECORD_SIZE),
    LiteralSpec("record_compaction_base", 0x082D1AFC, 4, 0x0A682618),
    LiteralSpec("record_address_stride", 0x082D1B34, 2, DIRECTORY_RECORD_SIZE),
    LiteralSpec("record_address_base", 0x082D1B38, 4, 0x0A682618),
    LiteralSpec("record_allocate_stride", 0x082D1BAA, 2, DIRECTORY_RECORD_SIZE),
    LiteralSpec("record_allocate_base", 0x082D1BAC, 4, 0x0A682618),
    LiteralSpec("record_cond1_stride", 0x082D1C02, 2, DIRECTORY_RECORD_SIZE),
    LiteralSpec("record_cond1_base", 0x082D1C04, 4, 0x0A682658),
    LiteralSpec("record_ver_text_stride", 0x082D1C52, 2, DIRECTORY_RECORD_SIZE),
    LiteralSpec("record_ver_text_base", 0x082D1C54, 4, 0x0A682668),
    LiteralSpec(
        "primary_directory_scan_file_offset",
        0x082D28C2,
        2,
        DIRECTORY_SCAN_FILE_OFFSET,
    ),
    LiteralSpec(
        "primary_directory_scan_size",
        0x082D28C4,
        2,
        DIRECTORY_SCAN_SIZE,
    ),
    LiteralSpec(
        "primary_directory_callback_minimum_minus_one",
        0x082D296C,
        2,
        DIRECTORY_CALLBACK_MINIMUM_BYTES - 1,
    ),
    LiteralSpec("primary_attribute_path_pointer", 0x082D2970, 4, 0x096299AC),
    LiteralSpec("primary_attribute_setter_pointer", 0x082D2978, 4, 0x082D189C),
    LiteralSpec("secondary_attribute_value", 0x082D3F18, 2, 0x3030),
    LiteralSpec(
        "secondary_directory_callback_minimum_minus_one",
        0x082D3F1A,
        2,
        DIRECTORY_CALLBACK_MINIMUM_BYTES - 1,
    ),
    LiteralSpec("secondary_attribute_path_pointer", 0x082D3F1C, 4, 0x096299AC),
    LiteralSpec("secondary_attribute_setter_pointer", 0x082D3F24, 4, 0x082D189C),
)


APP_RELEASE_LITERALS = (
    LiteralSpec("release_selector_base", 0x082D0F60, 2, 0x03D8),
    LiteralSpec("release_status_getter", 0x082D0F64, 4, 0x082D1D3C),
    LiteralSpec("release_record_count", 0x082D0F68, 4, 0x082D1A04),
    LiteralSpec("release_selected_record_setter", 0x082D0F6C, 4, 0x082D18EC),
    LiteralSpec("installed_release_getter", 0x082D0F70, 4, 0x082D1D0C),
    LiteralSpec("candidate_release_getter", 0x082D0F74, 4, 0x082D1C0C),
    LiteralSpec("release_text_comparator", 0x082D0F78, 4, 0x082D1810),
    LiteralSpec("installed_release_header_pointer", 0x082D1D18, 4, 0x08002160),
    LiteralSpec("record_sort_size", 0x082D1CB2, 2, DIRECTORY_RECORD_SIZE),
    LiteralSpec("record_sort_comparator", 0x082D1CB8, 4, 0x082D1866),
    LiteralSpec("record_sort_function", 0x082D1CBC, 4, 0x09337460),
    LiteralSpec("record_sort_base", 0x082D1CC0, 4, 0x0A682618),
    LiteralSpec("hmi_selection_selector", 0x090C20E0, 2, APP_RELEASE_SELECTOR),
    LiteralSpec("hmi_selection_release_call", 0x090C20E8, 4, 0x082D0EB4),
    LiteralSpec("hmi_page_selector", 0x090C22A4, 2, APP_RELEASE_SELECTOR),
    LiteralSpec("hmi_page_release_call", 0x090C22B0, 4, 0x082D0EB4),
    LiteralSpec("hmi_event_selector", 0x090C2418, 2, APP_RELEASE_SELECTOR),
    LiteralSpec("hmi_event_release_call", 0x090C2428, 4, 0x082D0EB4),
)


PROGRAM_DISC_LITERALS = (
    LiteralSpec("primary_mmain_read_size", 0x08649D88, 2, 0x0195),
    LiteralSpec("primary_mmain_path_pointer", 0x08649D90, 4, 0x09743F28),
    LiteralSpec("primary_mmain_buffer_pointer", 0x08649D94, 4, 0x0DA58F4C),
    LiteralSpec("primary_mmain_validator_pointer", 0x08649DA0, 4, 0x08453388),
    LiteralSpec("secondary_mmain_read_size", 0x0864A12E, 2, 0x0380),
    LiteralSpec("secondary_mmain_path_pointer", 0x0864A134, 4, 0x09743F28),
    LiteralSpec("secondary_mmain_buffer_pointer", 0x0864A138, 4, 0x0DA58F4C),
    LiteralSpec("secondary_mmain_validator_pointer", 0x0864A140, 4, 0x08453388),
    LiteralSpec("mmain_decoder_pointer", 0x084533D0, 4, 0x08453004),
    LiteralSpec("mmain_user_marker_pointer", 0x084533D4, 4, 0x096A3518),
)


LOADING_MODE_LITERALS = (
    LiteralSpec("loading_mode_state_setter", 0x082DE0D8, 4, 0x082DDB28),
    LiteralSpec(
        "installed_boot_family_buffer",
        0x082DE0DC,
        4,
        INSTALLED_BOOT_FAMILY_BUFFER,
    ),
    LiteralSpec("default_boot_family_pointer", 0x082DE0E0, 4, 0x0962D494),
    LiteralSpec("boot_family_copy", 0x082DE0E4, 4, 0x09338720),
    LiteralSpec("loading_family_record_writer", 0x082DE0E8, 4, 0x082DB350),
    LiteralSpec("boot_layout_getter", 0x082DE104, 4, 0x082DF838),
    LiteralSpec("boot_bank_marker_word", 0x082DE108, 4, 0x434D504C),
    LiteralSpec("installed_boot_family_primary", 0x082DE10C, 4, 0xA00110DC),
    LiteralSpec(
        "candidate_boot_family_offset",
        0x082DE110,
        4,
        BOOT_FAMILY_OFFSET,
    ),
    LiteralSpec("candidate_boot_file_reader", 0x082DE114, 4, 0x082DF178),
    LiteralSpec(
        "candidate_boot_family_buffer",
        0x082DE118,
        4,
        CANDIDATE_BOOT_FAMILY_BUFFER,
    ),
    LiteralSpec("boot_family_compare", 0x082DE11C, 4, 0x093386C0),
    LiteralSpec("magic_mode_state_setter", 0x082DE168, 4, 0x082DDB28),
    LiteralSpec(
        "loading_family_buffers_base",
        0x082DE16C,
        4,
        INSTALLED_BOOT_FAMILY_BUFFER,
    ),
    LiteralSpec("magic_loading_actions", 0x082DE178, 4, 0x082DBA04),
    LiteralSpec(
        "loading_family_record_writer_repeat",
        0x082DE17C,
        4,
        0x082DB350,
    ),
)


MAGIC_LOADING_LITERALS = (
    LiteralSpec("magic_loading_path_capacity", 0x082DBA64, 2, 0x0100),
    LiteralSpec("magic_loading_path_builder", 0x082DBA68, 4, 0x082DCD78),
    LiteralSpec(
        "magic_loading_directory_creator",
        0x082DBA6C,
        4,
        0x082E13A0,
    ),
    LiteralSpec(
        "magic_loading_family_root_selector_instruction",
        0x082DBA18,
        2,
        0xE450,
    ),
    LiteralSpec(
        "magic_loading_app_selector_instruction",
        0x082DBA28,
        2,
        0xE40C,
    ),
    LiteralSpec(
        "magic_loading_dsp_selector_instruction",
        0x082DBA36,
        2,
        0xE40D,
    ),
    LiteralSpec(
        "magic_loading_xtp_selector_instruction",
        0x082DBA44,
        2,
        0xE40E,
    ),
    LiteralSpec(
        "staging_path_family_getter",
        0x082DD298,
        4,
        0x082DE190,
    ),
    LiteralSpec(
        "staging_path_candidate_family_buffer",
        0x082DE19C,
        4,
        CANDIDATE_BOOT_FAMILY_BUFFER,
    ),
)


STAGING_LITERALS = (
    LiteralSpec("staged_handler_start_getter", 0x082DFF64, 4, 0x082DFF6C),
    LiteralSpec("staged_handler_table_pointer", 0x082DFF68, 4, 0x0962DCB4),
    LiteralSpec("staged_remove_path_builder", 0x082E0014, 4, 0x082DCD78),
    LiteralSpec("staged_component_directory_create", 0x082E0018, 4, 0x082E13A0),
    LiteralSpec("staged_backup_remove", 0x082E001C, 4, 0x082E1884),
    LiteralSpec("staged_copy_path_builder", 0x082E00EC, 4, 0x082DCD78),
    LiteralSpec("staged_candidate_copy", 0x082E00F0, 4, 0x082E1AE8),
    LiteralSpec("staged_post_copy_checksum", 0x082E00FC, 4, 0x082DFE4C),
    LiteralSpec("staged_invalid_temporary_remove", 0x082E0104, 4, 0x082E1884),
    LiteralSpec("staged_first_rename_path_builder", 0x082E01A4, 4, 0x082DCD78),
    LiteralSpec("staged_first_rename", 0x082E01A8, 4, 0x082E12DC),
    LiteralSpec("staged_second_rename_path_builder", 0x082E0248, 4, 0x082DCD78),
    LiteralSpec("staged_second_rename", 0x082E024C, 4, 0x082E12DC),
    LiteralSpec("staged_third_rename_path_builder", 0x082E02E8, 4, 0x082DCD78),
    LiteralSpec("staged_third_rename", 0x082E02EC, 4, 0x082E12DC),
    LiteralSpec("staged_old_temporary_path_builder", 0x082E0354, 4, 0x082DCD78),
    LiteralSpec("staged_old_temporary_remove", 0x082E0358, 4, 0x082E1884),
    LiteralSpec("staged_backup_copy_path_builder", 0x082E040C, 4, 0x082DCD78),
    LiteralSpec("staged_backup_copy", 0x082E0410, 4, 0x082E1AE8),
    LiteralSpec("staged_final_rename_path_builder", 0x082E04AC, 4, 0x082DCD78),
    LiteralSpec("staged_final_rename", 0x082E04B0, 4, 0x082E12DC),
)


SOURCE_BRIDGE_LITERALS = (
    LiteralSpec("source_root_string_copy", 0x082DBBE0, 4, 0x093384C0),
    LiteralSpec(
        "source_root_buffer",
        0x082DBBE4,
        4,
        PLD_SOURCE_ROOT_BUFFER,
    ),
    LiteralSpec("candidate_path_string_copy", 0x082DBC10, 4, 0x093384C0),
    LiteralSpec(
        "candidate_path_buffer",
        0x082DBC14,
        4,
        PLD_CANDIDATE_PATH_BUFFER,
    ),
    LiteralSpec(
        "session_source_descriptor",
        0x082DEA00,
        4,
        PLD_SOURCE_DESCRIPTOR_ADDRESS,
    ),
    LiteralSpec("session_source_root_setter", 0x082DEA04, 4, 0x082DBBC8),
    LiteralSpec("session_candidate_path_setter", 0x082DEA08, 4, 0x082DBBF8),
    LiteralSpec(
        "session_work_buffer_size",
        0x082DEA1C,
        4,
        PLD_WORK_BUFFER_SIZE,
    ),
    LiteralSpec("component_id_mapper", 0x082DE5A4, 4, 0x082DBA84),
    LiteralSpec("component_source_path_capacity", 0x082DE5A0, 2, 0x0100),
    LiteralSpec(
        "component_execute_message",
        0x082DE5A2,
        2,
        PLD_COMPONENT_EXECUTE_MESSAGE,
    ),
    LiteralSpec(
        "component_source_path_buffer",
        0x082DE5B0,
        4,
        PLD_SOURCE_PATH_BUFFER,
    ),
    LiteralSpec("component_source_path_builder", 0x082DE5B4, 4, 0x082DC948),
    LiteralSpec(
        "component_source_descriptor",
        0x082DE5B8,
        4,
        PLD_SOURCE_DESCRIPTOR_ADDRESS,
    ),
    LiteralSpec("component_pld_exe_control", 0x082DE5C4, 4, 0x0CBFED14),
    LiteralSpec("component_execute_sender", 0x082DE5C8, 4, 0x082DB908),
)


FLASH_SOURCE_BRIDGE_LITERALS = (
    LiteralSpec(
        "source_builder_splash_path_selector_instruction",
        0x082DCA78,
        2,
        0xE420,
    ),
    LiteralSpec(
        "source_builder_splash_staging_path_builder",
        0x082DCAB0,
        4,
        0x082DCD78,
    ),
    LiteralSpec(
        "source_builder_splash_directory_number_getter",
        0x082DCAB4,
        4,
        0x082C83EC,
    ),
    LiteralSpec(
        "source_builder_splash_type_format",
        0x082DCBEC,
        4,
        0x0962CE80,
    ),
    LiteralSpec(
        "source_builder_splash_first_file_resolver",
        0x082DCBF4,
        4,
        0x082DCC14,
    ),
    LiteralSpec(
        "source_builder_splash_storage_selector_instruction",
        0x082DCB24,
        2,
        0xE501,
    ),
    LiteralSpec(
        "staging_path_candidate_family_getter",
        0x082DD67C,
        4,
        0x082DE190,
    ),
    LiteralSpec(
        "staging_path_installed_family_getter",
        0x082DD6B4,
        4,
        0x082DE180,
    ),
    LiteralSpec(
        "skin_active_selector_instruction",
        0x082E29CC,
        2,
        0xE41E,
    ),
    LiteralSpec(
        "skin_cleanup_temporary_selector_instruction",
        0x082E29D6,
        2,
        0xE457,
    ),
    LiteralSpec("skin_cleanup_replace_wrapper", 0x082E2A44, 4, 0x082E1334),
    LiteralSpec("skin_cleanup_recursive_remove", 0x082E2A48, 4, 0x082E1A64),
    LiteralSpec(
        "skin_copy_temporary_selector_instruction",
        0x082E2AD6,
        2,
        0xE457,
    ),
    LiteralSpec("skin_recursive_directory_copy", 0x082E2B60, 4, 0x082E1C98),
    LiteralSpec(
        "skin_promote_active_selector_instruction",
        0x082E2B0C,
        2,
        0xE41E,
    ),
    LiteralSpec("skin_promote_replace_wrapper", 0x082E2B6C, 4, 0x082E1334),
    LiteralSpec(
        "boot_active_selector_instruction",
        0x082DED44,
        2,
        0xE409,
    ),
    LiteralSpec(
        "boot_directory_selector_instruction",
        0x082DED96,
        2,
        0xE40F,
    ),
    LiteralSpec("boot_staging_directory_create", 0x082DEE8C, 4, 0x082E13A0),
    LiteralSpec("boot_candidate_copy", 0x082DEE90, 4, 0x082E1AE8),
    LiteralSpec("boot_candidate_checksum", 0x082DEE98, 4, 0x082DF2B8),
    LiteralSpec("boot_flash_decision", 0x082DEEA0, 4, 0x082DEEAC),
    LiteralSpec("splash_source_stat", 0x082E71E0, 4, 0x082E1624),
    LiteralSpec("splash_source_open", 0x082E71F0, 4, 0x082E170C),
    LiteralSpec("splash_source_read", 0x082E71F4, 4, 0x082E146C),
    LiteralSpec("splash_flash_decision", 0x082E7210, 4, 0x082E721C),
)


LOADING_JOURNAL_LITERALS = (
    LiteralSpec("journal_create_path_selector", 0x082DB304, 4, 0x082DD74C),
    LiteralSpec("journal_create_open", 0x082DB308, 4, 0x082E170C),
    LiteralSpec("journal_create_close", 0x082DB30C, 4, 0x082E15DC),
    LiteralSpec("journal_remove_path_selector", 0x082DB344, 4, 0x082DD74C),
    LiteralSpec("journal_remove_stat", 0x082DB348, 4, 0x082E1624),
    LiteralSpec("journal_remove_file", 0x082DB34C, 4, 0x082E1884),
    LiteralSpec("journal_status_path_selector", 0x082DB60C, 4, 0x082DD74C),
    LiteralSpec("journal_status_stat", 0x082DB610, 4, 0x082E1624),
    LiteralSpec("journal_status_open", 0x082DB61C, 4, 0x082E170C),
    LiteralSpec("journal_status_read", 0x082DB620, 4, 0x082E146C),
    LiteralSpec("journal_status_close", 0x082DB624, 4, 0x082E15DC),
    LiteralSpec("journal_status_write", 0x082DB628, 4, 0x082E0F0C),
    LiteralSpec("component_result_status_writer", 0x082DE3A4, 4, 0x082DB470),
    LiteralSpec("normal_session_journal_create", 0x082DEA38, 4, 0x082DB2E0),
)


STAGED_COMPONENTS = (
    StagedComponentSpec("APP", 6, "APP", "APP.BIN", "APP.BAK", "APP.TMP"),
    StagedComponentSpec("DSP", 7, "DSP", "DSP.BIN", "DSP.BAK", "DSP.TMP"),
    StagedComponentSpec("XTP", 8, "XTP", "XTP.BIN", "XTP.BAK", "XTP.TMP"),
)


PLD_SOURCE_BRIDGE_COMPONENTS = (
    PldSourceBridgeComponentSpec(
        "APP",
        10,
        6,
        "selected_candidate_record_path",
        None,
        2,
    ),
    PldSourceBridgeComponentSpec(
        "DSP",
        11,
        7,
        "first_ordinary_file",
        "DSP",
        5,
    ),
    PldSourceBridgeComponentSpec(
        "XTP",
        12,
        8,
        "first_ordinary_file",
        "XTP",
        8,
    ),
)


STAGED_OPERATIONS = (
    StagedOperationSpec("remove_backup", "remove", "backup", None, False, False),
    StagedOperationSpec(
        "copy_candidate_to_temporary",
        "copy",
        "candidate",
        "temporary",
        True,
        True,
    ),
    StagedOperationSpec(
        "temporary_to_backup", "rename", "temporary", "backup", False, False
    ),
    StagedOperationSpec(
        "active_to_temporary", "rename", "active", "temporary", False, False
    ),
    StagedOperationSpec(
        "backup_to_active", "rename", "backup", "active", False, False
    ),
    StagedOperationSpec(
        "remove_old_temporary", "remove", "temporary", None, False, False
    ),
    StagedOperationSpec(
        "copy_active_to_temporary",
        "copy",
        "active",
        "temporary",
        False,
        False,
    ),
    StagedOperationSpec(
        "temporary_to_backup_final",
        "rename",
        "temporary",
        "backup",
        False,
        False,
    ),
)


LOADING_JOURNAL_STATUS_FIELDS = (
    LoadingJournalStatusFieldSpec("load_mode", (0,), 0x08),
    LoadingJournalStatusFieldSpec("before_proc", (1,), 0x0C),
    LoadingJournalStatusFieldSpec("app_prog", (6,), 0x10),
    LoadingJournalStatusFieldSpec("skin_prog", (2,), 0x14),
    LoadingJournalStatusFieldSpec("boot_prog", (3,), 0x18),
    LoadingJournalStatusFieldSpec("splash_prog", (4, 5), 0x1C),
    LoadingJournalStatusFieldSpec("dsp_prog", (7,), 0x20),
    LoadingJournalStatusFieldSpec("lang_prog", (0x15,), 0x24),
    LoadingJournalStatusFieldSpec("xtp_proc", (8,), 0x28),
    LoadingJournalStatusFieldSpec("ecu_proc", (9,), 0x2C),
    LoadingJournalStatusFieldSpec("audio_proc", (0x0A,), 0x30),
    LoadingJournalStatusFieldSpec("equ_proc", (0x0B,), 0x34),
    LoadingJournalStatusFieldSpec("hdradio_proc", (0x0C,), 0x38),
    LoadingJournalStatusFieldSpec("xmradio_proc", (0x0D,), 0x3C),
    LoadingJournalStatusFieldSpec("disp_proc", (0x0E,), 0x40),
    LoadingJournalStatusFieldSpec("dtv_proc", (0x0F,), 0x44),
    LoadingJournalStatusFieldSpec("data_proc", (0x10,), 0x48),
    LoadingJournalStatusFieldSpec("subcpu_proc", (0x11,), 0x4C),
    LoadingJournalStatusFieldSpec("ecu_af_proc", (0x12,), 0x50),
    LoadingJournalStatusFieldSpec("cnf_proc", (0x13,), 0x54),
    LoadingJournalStatusFieldSpec("after_proc", (0x14,), 0x58),
)


TRANSPORT_LITERALS = (
    LiteralSpec("pldck_registry_name_pointer", 0x09F500D0, 4, 0x09F50A98),
    LiteralSpec("pldck_registry_handler_pointer", 0x09F500D4, 4, 0x082DAF74),
    LiteralSpec("pld_data_volume_getter", 0x082E24C4, 4, 0x083A467C),
    LiteralSpec("pld_object_5_data_volume_slot", 0x082E2472, 2, 0xE901),
    LiteralSpec("data_volume_lookup_pointer", 0x083A46B8, 4, 0x083A4CA0),
    LiteralSpec("data_volume_object_table", 0x083A4CC4, 4, 0x0A884B78),
    LiteralSpec("map_update_data_volume_getter", 0x08D502B0, 4, 0x083A467C),
    LiteralSpec("map_update_dvd_data_volume_slot", 0x08D50016, 2, 0xE500),
    LiteralSpec("map_update_usb_data_volume_slot", 0x08D5002C, 2, 0xE503),
    LiteralSpec("map_update_hdd_data_volume_slot", 0x08D50042, 2, 0xE502),
    LiteralSpec("usb_manager_object_initializer", 0x089D9390, 4, 0x089D98CC),
    LiteralSpec("usb_manager_data_volume_getter", 0x089D9910, 4, 0x083A467C),
    LiteralSpec("usb_manager_data_volume_slot", 0x089D98E0, 2, 0xE503),
    LiteralSpec("usb_mount_name_pointer", 0x084E97E4, 4, 0x09F83C14),
    LiteralSpec("usb_mass_storage_task_pointer", 0x084E9840, 4, 0x096C4B30),
    LiteralSpec("usb_eligibility_data_volume_getter", 0x08F42D2C, 4, 0x083A467C),
    LiteralSpec(
        "usb_eligibility_recognition_status_reader",
        0x08F42D34,
        4,
        0x083A4964,
    ),
    LiteralSpec("usb_eligibility_media_type_reader", 0x08F42D3C, 4, 0x083A4880),
    LiteralSpec("usb_logical_root_pointer", 0x084E3B30, 4, 0x096C2128),
    LiteralSpec("usb_logical_root_mount", 0x084E3B40, 4, 0x084EB85C),
    LiteralSpec("usb_marker_path_format_pointer", 0x089DA104, 4, 0x09858A74),
    LiteralSpec("usb_marker_root_pointer", 0x089DA108, 4, 0x09858A7C),
    LiteralSpec("usb_marker_filename_pointer", 0x089DA10C, 4, 0x09858A80),
    LiteralSpec("usb_marker_path_formatter", 0x089DA110, 4, 0x0933C0C0),
    LiteralSpec("usb_marker_stat", 0x089DA114, 4, 0x0933B0C0),
    LiteralSpec("app_metadata_ioctl_pointer", 0x0933B0B8, 4, 0x0933FB00),
    LiteralSpec("app_stat_open_pointer", 0x0933B110, 4, 0x0933F560),
    LiteralSpec("app_stat_metadata_pointer", 0x0933B114, 4, 0x0933B0A0),
    LiteralSpec("app_stat_close_pointer", 0x0933B118, 4, 0x0933F940),
    LiteralSpec("app_open_core_pointer", 0x0933F574, 4, 0x0933F580),
    LiteralSpec("app_close_core_pointer", 0x0933F984, 4, 0x09340B80),
    LiteralSpec("app_read_core_pointer", 0x0933FA94, 4, 0x09340C40),
    LiteralSpec("stock_line_reader_read_pointer", 0x0933D260, 4, 0x0933FA40),
    LiteralSpec("app_seek_ioctl_pointer", 0x0933FC14, 4, 0x0933FB00),
    LiteralSpec("stock_dsp_stat_pointer", 0x0848D140, 4, 0x0933B0C0),
    LiteralSpec("stock_dsp_open_pointer", 0x0848D158, 4, 0x0933F560),
    LiteralSpec("stock_dsp_close_pointer", 0x0848D17C, 4, 0x0933F940),
    LiteralSpec("stock_dsp_seek_pointer", 0x0848D32C, 4, 0x0933FB20),
    LiteralSpec("stock_dsp_read_pointer", 0x0848D334, 4, 0x0933FA40),
    LiteralSpec("usb_insert_marker_probe", 0x089D9A98, 4, 0x089DA0A8),
    LiteralSpec("usb_insert_debug_mode_start", 0x089D9AA0, 4, 0x084EF81C),
    LiteralSpec("usb_insert_debug_wait_create", 0x089D9AA4, 4, 0x082097D8),
    LiteralSpec("usb_insert_debug_wait_take", 0x089D9AA8, 4, 0x082098B8),
    LiteralSpec("usb_insert_directory_scan", 0x089D9AB4, 4, 0x089DA790),
    LiteralSpec("usb_insert_userdata_scan", 0x089D9AC0, 4, 0x089DA17C),
    LiteralSpec("usb_insert_recognition_status_writer", 0x089D9AC8, 4, 0x089D9D98),
    LiteralSpec("usb_insert_warning_writer", 0x089D9ACC, 4, 0x089D9E34),
    LiteralSpec("usb_insert_media_type_writer", 0x089D9AD8, 4, 0x089D9C2C),
    LiteralSpec("usb_insert_media_data_writer", 0x089D9ADC, 4, 0x089D9CCC),
    LiteralSpec("usb_media_type_table_pointer", 0x089D9C90, 4, 0x09FE3B10),
    LiteralSpec("usb_media_type_object_writer", 0x089D9C94, 4, 0x083A46BC),
    LiteralSpec("usb_recognition_status_table_pointer", 0x089D9DFC, 4, 0x09FE3B58),
    LiteralSpec("usb_recognition_status_object_writer", 0x089D9E00, 4, 0x083A47BC),
    LiteralSpec("usb_warning_table_pointer", 0x089D9E98, 4, 0x09FE3B68),
    LiteralSpec("usb_warning_object_writer", 0x089D9E9C, 4, 0x083A4764),
    LiteralSpec("package_device_state_base_getter", 0x082D1D90, 4, 0x0A6825E0),
    LiteralSpec("package_device_state_base_setter", 0x082D1DA4, 4, 0x0A6825E0),
    LiteralSpec("boot_mode_register", 0x082C02F0, 4, 0xB80F0022),
    LiteralSpec("boot_mode_storage", 0x082C02F8, 4, 0x09F74810),
    LiteralSpec("early_boot_mode_getter", 0x082D5DE0, 4, 0x082C01C4),
    LiteralSpec("early_boot_stage_handler", 0x082D5DE4, 4, 0x082D71B0),
    LiteralSpec("boot_stage_system_mode_getter", 0x082D72AC, 4, 0x082D63D8),
    LiteralSpec("boot_stage_runtime_predicate", 0x082D72B0, 4, 0x082BDE2C),
    LiteralSpec("boot_stage_directory_scanner", 0x082D72CC, 4, 0x082D6D04),
    LiteralSpec("boot_stage_source_path", 0x082D72D0, 4, 0x0962ABF0),
    LiteralSpec("boot_stage_splash_path", 0x082D72D4, 4, 0x0962AC00),
    LiteralSpec("boot_stage_maximum_payload", 0x082D6E00, 4, 0x00400000),
    LiteralSpec("boot_stage_payload_loader", 0x082D6E04, 4, 0x082D6B7E),
    LiteralSpec("boot_stage_delete_tree", 0x082D6E1C, 4, 0x082C433C),
    LiteralSpec("boot_stage_hdd_to_flash_log", 0x082D6CBC, 4, 0x0962A920),
    LiteralSpec("boot_mode_decode_guard", 0x082C02E8, 4, 0x09F74820),
    LiteralSpec("boot_mode_selector_storage", 0x082C02EC, 4, 0x09F7480C),
    LiteralSpec("boot_mode_code_storage", 0x082C02F4, 4, 0x09F7480D),
    LiteralSpec("boot_mode_setter_storage", 0x082C01E8, 4, 0x09F74810),
    LiteralSpec("boot_stage_system_mode_storage", 0x082D63F8, 4, 0x09F74A70),
    LiteralSpec("boot_stage_system_mode_resolver", 0x082D63FC, 4, 0x082D54D4),
    LiteralSpec("boot_stage_system_mode_setter_storage", 0x082D6410, 4, 0x09F74A70),
    LiteralSpec("system_mode_link_probe_address", 0x082D5568, 4, 0x082D54D4),
    LiteralSpec("system_mode_link_probe_mask", 0x082D556C, 4, 0x1F000000),
    LiteralSpec("system_mode_link_probe_match", 0x082D5570, 4, 0x08000000),
    LiteralSpec("system_mode_setter_reference", 0x082D5574, 4, 0x082D6400),
    LiteralSpec("runtime_predicate_sram_offset", 0x082BDE6E, 2, 0x00CC),
    LiteralSpec("runtime_predicate_region_lookup", 0x082BDE70, 4, 0x082BDF4C),
    LiteralSpec("runtime_predicate_sram_pointer", 0x082BDE74, 4, 0x0D1B3A7C),
    LiteralSpec("predicate_setter_sram_offset", 0x082BDED6, 2, 0x00CC),
    LiteralSpec("predicate_setter_region_lookup", 0x082BDED8, 4, 0x082BDF4C),
    LiteralSpec("predicate_setter_sram_pointer", 0x082BDEDC, 4, 0x0D1B3A7C),
    LiteralSpec("sram_block_binder_requested_size", 0x082BE038, 2, 0x00E0),
    LiteralSpec("sram_block_binder_minimum_size", 0x082BE03A, 2, 0x00DF),
    LiteralSpec("sram_block_binder_state_pointer", 0x082BE03C, 4, 0x0D1B3A7C),
    LiteralSpec("sram_block_binder_directory", 0x082BE040, 4, 0x0820B308),
    LiteralSpec("sram_block_binder_base_alias", 0x082BE044, 4, 0x0A67F424),
    LiteralSpec("sram_block_binder_payload_alias", 0x082BE048, 4, 0x0D1B3A94),
    LiteralSpec("sram_block_binder_signature", 0x082BE04C, 4, 0x0962040C),
    LiteralSpec("sram_block_binder_ready_flag", 0x082BE054, 4, 0x09F747D4),
    LiteralSpec("sram_block_binder_registrar", 0x082BE058, 4, 0x082BDEE0),
    LiteralSpec("sram_region_table_base", 0x082BDF38, 4, 0x09F74768),
    LiteralSpec("sram_region_window_base", 0x082BDF3C, 4, 0xA8001000),
    LiteralSpec("sram_region_address_column", 0x082BDF40, 4, 0x09F7476C),
    LiteralSpec("sram_region_size_column", 0x082BDF44, 4, 0x09F74770),
    LiteralSpec("sram_region_window_limit", 0x082BDF48, 4, 0xA800107F),
    LiteralSpec("sram_region_lookup_value_column", 0x082BDF78, 4, 0x09F7476C),
    LiteralSpec("sram_region_lookup_key_column", 0x082BDF7C, 4, 0x09F74768),
    LiteralSpec("system_init_boot_mode_decoder", 0x082BCF10, 4, 0x082C0208),
    LiteralSpec("system_init_sram_binder", 0x082BCF24, 4, 0x082BDFB4),
    LiteralSpec("system_init_sram_validator", 0x082BCF38, 4, 0x082C102C),
    LiteralSpec("secondary_entry_system_init", 0x082118AC, 4, 0x082BCE4C),
    LiteralSpec("secondary_entry_boot_stage_dispatch", 0x082118B0, 4, 0x082D5D04),
)


PACKAGE_DEVICE_TRANSITIONS = (
    DeviceTransitionSpec(
        "package_source_init_21ec",
        0x082D21EC,
        0x082D2210,
        0x082D1CC4,
        1,
        (0x082D21E6,),
    ),
    DeviceTransitionSpec(
        "package_source_init_2240",
        0x082D2240,
        0x082D2260,
        0x082D1CC4,
        1,
        (0x082D223A,),
    ),
    DeviceTransitionSpec(
        "package_source_init_22cc",
        0x082D22CC,
        0x082D22FC,
        0x082D1CC4,
        1,
        (0x082D22C6,),
    ),
    DeviceTransitionSpec(
        "package_source_init_25da",
        0x082D25DA,
        0x082D2608,
        0x082D1CC4,
        1,
        (0x082D2596, 0x082D25AA, 0x082D25D4),
    ),
    DeviceTransitionSpec(
        "package_source_init_264a",
        0x082D264A,
        0x082D2690,
        0x082D1CC4,
        1,
        (0x082D2644,),
    ),
    DeviceTransitionSpec(
        "package_source_init_26da",
        0x082D26DA,
        0x082D2730,
        0x082D1CC4,
        1,
        (0x082D26D4,),
    ),
    DeviceTransitionSpec(
        "package_source_init_3ce0",
        0x082D3CE0,
        0x082D3D04,
        0x082D1CC4,
        1,
        (0x082D3CDA,),
    ),
    DeviceTransitionSpec(
        "package_device_set_2370",
        0x082D2370,
        0x082D2398,
        0x082D1D94,
        7,
        (0x082D2372,),
    ),
    DeviceTransitionSpec(
        "package_device_set_23f8",
        0x082D23F8,
        0x082D241C,
        0x082D1D94,
        6,
        (0x082D23FA,),
    ),
    DeviceTransitionSpec(
        "package_device_set_3a76",
        0x082D3A76,
        0x082D3AC0,
        0x082D1D94,
        6,
        (0x082D3A78,),
    ),
    DeviceTransitionSpec(
        "package_device_set_3a8c",
        0x082D3A8C,
        0x082D3AC0,
        0x082D1D94,
        7,
        (0x082D3A8E,),
    ),
    DeviceTransitionSpec(
        "package_device_set_3aa2",
        0x082D3AA2,
        0x082D3AC0,
        0x082D1D94,
        7,
        (0x082D3AA4,),
    ),
    DeviceTransitionSpec(
        "package_device_set_3bf8",
        0x082D3BF8,
        0x082D3C20,
        0x082D1D94,
        7,
        (0x082D3BFA,),
    ),
    DeviceTransitionSpec(
        "package_device_set_3c88",
        0x082D3C88,
        0x082D3CAC,
        0x082D1D94,
        6,
        (0x082D3C8A,),
    ),
)


BOOT_MODE_MAP = {
    0x00: (1, 0x10),
    0x08: (2, 0x11),
    0x10: (3, 0x2A),
    0x18: (4, 0x28),
    0x20: (5, 0x18),
    0x28: (6, 0x13),
    0x30: (7, 0x2C),
    0x38: (8, 0x28),
}


STARTUP_GATE_SECONDARY_DISPATCHER_ADDRESS = 0x08004AC0
STARTUP_GATE_SECONDARY_ENTRY_ADDRESS = 0x08211638
STARTUP_GATE_SYSTEM_INIT_ADDRESS = 0x082BCE4C
STARTUP_GATE_DISPATCH_ADDRESS = 0x082D5D04

STARTUP_GATE_BOOT_MODE_DECODER_ADDRESS = 0x082C0208
STARTUP_GATE_BOOT_MODE_GETTER_ADDRESS = 0x082C01C4
STARTUP_GATE_BOOT_MODE_SETTER_ADDRESS = 0x082C01D8
STARTUP_GATE_BOOT_MODE_STATE_ADDRESS = 0x09F74810
STARTUP_GATE_BOOT_MODE_GUARD_ADDRESS = 0x09F74820
STARTUP_GATE_BOOT_MODE_SELECTOR_ADDRESS = 0x09F7480C
STARTUP_GATE_BOOT_MODE_CODE_ADDRESS = 0x09F7480D
STARTUP_GATE_BOOT_MODE_REGISTER_ADDRESS = 0xB80F0022
STARTUP_GATE_BOOT_MODE_SELECTOR_MASK = 0x38
STARTUP_GATE_REQUIRED_BOOT_MODE = 1

STARTUP_GATE_SYSTEM_MODE_GETTER_ADDRESS = 0x082D63D8
STARTUP_GATE_SYSTEM_MODE_SETTER_ADDRESS = 0x082D6400
STARTUP_GATE_SYSTEM_MODE_RESOLVER_ADDRESS = 0x082D54D4
STARTUP_GATE_SYSTEM_MODE_STATE_ADDRESS = 0x09F74A70
STARTUP_GATE_SYSTEM_MODE_SENTINEL = 3
STARTUP_GATE_SYSTEM_MODE_LINK_PROBE_ADDRESS = 0x082D5568
STARTUP_GATE_SYSTEM_MODE_LINK_MASK_ADDRESS = 0x082D556C
STARTUP_GATE_SYSTEM_MODE_LINK_MATCH_ADDRESS = 0x082D5570
STARTUP_GATE_REQUIRED_SYSTEM_MODE = 2

STARTUP_GATE_PREDICATE_ADDRESS = 0x082BDE2C
STARTUP_GATE_PREDICATE_SETTER_ADDRESS = 0x082BDE78
STARTUP_GATE_PREDICATE_CONSUMER_ADDRESS = 0x082D71B0
STARTUP_GATE_PREDICATE_FIELD_OFFSET_ADDRESS = 0x082BDE6E
STARTUP_GATE_PREDICATE_FIELD_OFFSET = 0x00CC
STARTUP_GATE_REQUIRED_PREDICATE_VALUE = 1

STARTUP_GATE_SRAM_STATE_ADDRESS = 0x0D1B3A7C
STARTUP_GATE_SRAM_BASE_ALIAS_ADDRESS = 0x0A67F424
STARTUP_GATE_SRAM_PAYLOAD_ALIAS_ADDRESS = 0x0D1B3A94
STARTUP_GATE_SRAM_READY_FLAG_ADDRESS = 0x09F747D4
STARTUP_GATE_SRAM_BINDER_ADDRESS = 0x082BDFB4
STARTUP_GATE_SRAM_VALIDATOR_ADDRESS = 0x082C102C
STARTUP_GATE_RESOURCE_DIRECTORY_ADDRESS = 0x0820B308
STARTUP_GATE_SRAM_RESOURCE_ID = 0x48
STARTUP_GATE_SRAM_REQUESTED_BYTES = 0x00E0
STARTUP_GATE_SRAM_SIGNATURE_ADDRESS = 0x0962040C
STARTUP_GATE_SRAM_SIGNATURE = b"v114"

STARTUP_GATE_REGION_REGISTRAR_ADDRESS = 0x082BDEE0
STARTUP_GATE_REGION_LOOKUP_ADDRESS = 0x082BDF4C
STARTUP_GATE_REGION_TABLE_ADDRESS = 0x09F74768
STARTUP_GATE_REGION_WINDOW_BASE_ADDRESS = 0x082BDF3C
STARTUP_GATE_REGION_WINDOW_LIMIT_ADDRESS = 0x082BDF48
STARTUP_GATE_REGION_RECORD_BYTES = 12
STARTUP_GATE_REGION_RECORD_COUNT = 9
STARTUP_GATE_REGION_PREDICATE_KEY = 0
STARTUP_GATE_NAMED_REGIONS = (
    (1, 0x082CAF28, "FactRunMode"),
    (2, 0x082CAF9C, "TimeLaunch"),
)
STARTUP_GATE_REGION_ITEM_KEYS = (
    (0x3C, 3),
    (0x3D, 4),
    (0x3F, 5),
    (0x40, 6),
    (0x48, 8),
)
STARTUP_GATE_REGION_MAPPER_ADDRESS = 0x082CD608
STARTUP_GATE_REGION_GENERIC_SETTER_ADDRESS = 0x082CD648
STARTUP_GATE_REGION_GENERIC_GETTER_ADDRESS = 0x082CD684

SH4_BSR_OPCODE = 0xB000
SH4_BRA_OPCODE = 0xA000
SH4_PC_RELATIVE_DISPLACEMENT_BITS = 12


DATA_VOLUME_SLOT_NAMES = {
    0: "DVD",
    1: "legacy CF",
    2: "HDD",
    3: "USB",
}


STAGED_HANDLER_TABLE = U32TableSpec(
    "app_dsp_xtp_file_handlers",
    0x0962DCB4,
    (
        0x082DFF78,
        0x082E0028,
        0x082E010C,
        0x082E01AC,
        0x082E0250,
        0x082E02F0,
        0x082E035C,
        0x082E0414,
    ),
)


PLD_APP_DSP_XTP_EVENT_TABLES = U32TableSpec(
    "pld_app_dsp_xtp_event_tables",
    0x0962BBB0,
    (
        *(
            (
                0x082DE528,
                0x082DE51C,
                0x082DE5CC,
                0x082DE720,
                0x082DE76C,
                0x082DE800,
                0x082DEAE4,
                0x082DE51C,
                0x082DE840,
            )
            * 3
        ),
    ),
)


PLD_SKIN_EVENT_TABLE = U32TableSpec(
    "pld_skin_event_table",
    0x0962BA9C,
    (
        0x082DE528,
        0x082DE51C,
        0x082DE5CC,
        0x082DE720,
        0x082DE76C,
        0x082DE800,
        0x082DEA40,
        0x082DE51C,
        0x082DE840,
    ),
)


PLD_BOOT_EVENT_TABLE = U32TableSpec(
    "pld_boot_event_table",
    0x0962BAC0,
    PLD_SKIN_EVENT_TABLE.values,
)


PLD_SPLASH_EVENT_TABLE = U32TableSpec(
    "pld_splash_event_table",
    0x0962BAE4,
    (
        0x082DE528,
        0x082DE51C,
        0x082DEAA8,
        0x082DE720,
        0x082DE76C,
        0x082DE800,
        0x082DEA40,
        0x082DE51C,
        0x082DE840,
    ),
)


PLD_STATES = (
    PldStateSpec(0, "init", None, "control", 0x0962C834, "DPLD_MGR_LOCAL_STS_INIT"),
    PldStateSpec(
        1,
        "load_mode",
        0,
        "component",
        0x0962C814,
        "DPLD_MGR_LOCAL_STS_LOAD_MODE",
    ),
    PldStateSpec(
        2,
        "loading",
        None,
        "control",
        0x0962C7F8,
        "DPLD_MGR_LOCAL_STS_LOADING",
    ),
    PldStateSpec(
        3,
        "before_proc",
        1,
        "component",
        0x0962C7D8,
        "DPLD_MGR_LOCAL_STS_BEFORE_PROC",
    ),
    PldStateSpec(
        4,
        "flash",
        None,
        "composite",
        0x0962C7B8,
        "DPLD_MGR_LOCAL_STS_FLASH_PROG",
    ),
    PldStateSpec(
        5,
        "skin",
        2,
        "component",
        0x0962C798,
        "DPLD_MGR_LOCAL_STS_SKIN_PROG",
    ),
    PldStateSpec(
        6,
        "boot",
        3,
        "component",
        0x0962C77C,
        "DPLD_MGR_LOCAL_STS_BOT_PROG",
    ),
    PldStateSpec(
        7,
        "splash",
        4,
        "component",
        0x0962C75C,
        "DPLD_MGR_LOCAL_STS_SPLASH_PROG",
    ),
    PldStateSpec(
        8,
        "splash_only",
        5,
        "component",
        0x0962C738,
        "DPLD_MGR_LOCAL_STS_SPLASH_ONLY_PROG",
    ),
    PldStateSpec(
        9,
        "navi",
        None,
        "composite",
        0x0962C718,
        "DPLD_MGR_LOCAL_STS_NAVI_PROG",
    ),
    PldStateSpec(
        10,
        "app",
        6,
        "component",
        0x0962C6FC,
        "DPLD_MGR_LOCAL_STS_APP_PROG",
    ),
    PldStateSpec(
        11,
        "dsp",
        7,
        "component",
        0x0962C6E0,
        "DPLD_MGR_LOCAL_STS_DSP_PROG",
    ),
    PldStateSpec(
        12,
        "xtp",
        8,
        "component",
        0x0962C6C4,
        "DPLD_MGR_LOCAL_STS_XTP_PROG",
    ),
    PldStateSpec(
        13,
        "ecu",
        9,
        "component",
        0x0962C6A8,
        "DPLD_MGR_LOCAL_STS_ECU_PROG",
    ),
    PldStateSpec(
        14,
        "audio",
        10,
        "component",
        0x0962C688,
        "DPLD_MGR_LOCAL_STS_AUDIO_PROG",
    ),
    PldStateSpec(
        15,
        "equalizer",
        11,
        "component",
        0x0962C66C,
        "DPLD_MGR_LOCAL_STS_EQU_PROG",
    ),
    PldStateSpec(
        16,
        "hd_radio",
        12,
        "component",
        0x0962C64C,
        "DPLD_MGR_LOCAL_STS_HDRADIO_PROG",
    ),
    PldStateSpec(
        17,
        "xm_radio",
        13,
        "component",
        0x0962C62C,
        "DPLD_MGR_LOCAL_STS_XMRADIO_PROG",
    ),
    PldStateSpec(
        18,
        "display",
        14,
        "component",
        0x0962C60C,
        "DPLD_MGR_LOCAL_STS_DISP_PROG",
    ),
    PldStateSpec(
        19,
        "dtv_program",
        15,
        "component",
        0x0962C5F0,
        "DPLD_MGR_LOCAL_STS_DTV_PROG",
    ),
    PldStateSpec(
        20,
        "dtv_data",
        16,
        "component",
        0x0962C5D4,
        "DPLD_MGR_LOCAL_STS_DTV_DATA",
    ),
    PldStateSpec(
        21,
        "subcpu",
        17,
        "component",
        0x0962C5B4,
        "DPLD_MGR_LOCAL_STS_SUBCPU_PROG",
    ),
    PldStateSpec(
        22,
        "ecu_after",
        18,
        "component",
        0x0962C594,
        "DPLD_MGR_LOCAL_STS_ECU_AF_PROG",
    ),
    PldStateSpec(
        23,
        "config",
        19,
        "component",
        0x0962C578,
        "DPLD_MGR_LOCAL_STS_CNF_PROG",
    ),
    PldStateSpec(
        24,
        "after_proc",
        20,
        "component",
        0x0962C558,
        "DPLD_MGR_LOCAL_STS_AFTER_PROC",
    ),
    PldStateSpec(
        25,
        "language",
        21,
        "component",
        0x0962C538,
        "DPLD_MGR_LOCAL_STS_LANG_PROG",
    ),
    PldStateSpec(26, "end", None, "terminal", 0x0962C520, "DPLD_MGR_LOCAL_STS_END"),
)


PLD_STATE_NAME_TABLE = U32TableSpec(
    "pld_state_name_and_next_state_table",
    0x0962C44C,
    (
        *(
            value
            for state in PLD_STATES[:-1]
            for value in (state.name_address, state.state_id + 1)
        ),
        PLD_STATES[-1].name_address,
    ),
)


PLD_COMPONENT_HANDLER_TABLE = U32TableSpec(
    "pld_component_handlers",
    0x0962B69C,
    (
        0x082DAF04,
        0x082DADA4,
        0x082DA858,
        0x082DA2D8,
        0x082DA908,
        0x082DA9B8,
        0x082DA388,
        0x082DA388,
        0x082DA388,
        0x082DA438,
        0x082DA4E8,
        0x082DA4E8,
        0x082DA4E8,
        0x082DA4E8,
        0x082DA598,
        0x082DAB30,
        0x082DAB30,
        0x082DA648,
        0x082DA6F8,
        0x082DAA68,
        0x082DAE54,
        0x082DA7A8,
    ),
)


PLD_APP_DSP_XTP_STATE_TABLE = U32TableSpec(
    "pld_app_dsp_xtp_states",
    0x0962B0B4,
    (
        0x082DFB10,
        0,
        0,
        0x082DFBC0,
        30,
        0,
        0x082DFF04,
        60,
        0,
        0x082E04B4,
        80,
        0,
        0,
        0,
        2,
        0x082E04E4,
        0,
        3,
        0x082E04F0,
        0,
        0,
    ),
)


PLD_BOOT_STATE_TABLE = U32TableSpec(
    "pld_boot_states",
    0x0962B024,
    (
        0x082DED2C,
        0,
        0,
        0x082DF0EC,
        10,
        0,
        0x082DF3D8,
        20,
        0,
        0x082DF658,
        30,
        0,
        0x082DF3D8,
        40,
        0,
        0x082DF658,
        50,
        0,
        0x082DF3D8,
        60,
        0,
        0x082DF658,
        70,
        0,
        0x082DF8F4,
        90,
        0,
        0,
        0,
        2,
        0x082DF8C4,
        0,
        3,
        0x082DF8E8,
        0,
        0,
    ),
)


PLD_LANGUAGE_STATE_TABLE = U32TableSpec(
    "pld_language_states",
    0x0962B108,
    (
        0x082E04FC,
        0,
        0,
        0x082E0918,
        10,
        0,
        0x082E0A28,
        20,
        0,
        0x082E0AE0,
        90,
        0,
        0,
        0,
        2,
        0x082E0B08,
        0,
        3,
        0x082E0B14,
        0,
        0,
    ),
)


PLD_SKIN_STATE_TABLE = U32TableSpec(
    "pld_skin_states",
    0x0962B408,
    (
        0x082E28BC,
        0,
        0,
        0x082E29A4,
        10,
        0,
        0x082E2AB0,
        30,
        0,
        0x082E2B74,
        90,
        0,
        0,
        0,
        2,
        0x082E2B9C,
        0,
        3,
        0x082E2BA8,
        0,
        0,
    ),
)


PLD_SPLASH_STATE_TABLE = U32TableSpec(
    "pld_splash_states",
    0x0962B45C,
    (
        0x082E7050,
        0,
        0,
        0x082E7340,
        30,
        0,
        0x082E7468,
        60,
        0,
        0x082E7590,
        70,
        0,
        0x082E7590,
        75,
        0,
        0x082E773C,
        80,
        0,
        0,
        0,
        2,
        0x082E770C,
        0,
        3,
        0x082E7730,
        0,
        0,
    ),
)


PLD_FLASH_SOURCE_BRIDGE_COMPONENTS = (
    PldFlashBridgeComponentSpec(
        "SKIN",
        5,
        2,
        PLD_SKIN_EVENT_TABLE,
        PLD_SKIN_STATE_TABLE,
        "directory_tree",
        "outer_wrapper",
        ("SKIN",),
        None,
    ),
    PldFlashBridgeComponentSpec(
        "BOT",
        6,
        3,
        PLD_BOOT_EVENT_TABLE,
        PLD_BOOT_STATE_TABLE,
        "first_ordinary_file",
        "outer_wrapper",
        ("BOT",),
        None,
    ),
    PldFlashBridgeComponentSpec(
        "SPLASH",
        7,
        4,
        PLD_SPLASH_EVENT_TABLE,
        PLD_SPLASH_STATE_TABLE,
        "first_ordinary_file",
        "installed_family",
        ("SKIN", "SPLASH", "TYPE<n>"),
        1,
    ),
)


PLD_SPLASH_ONLY_STATE_TABLE = U32TableSpec(
    "pld_splash_only_states",
    0x0962B4C8,
    (
        0x082E7050,
        0,
        0,
        0x082E7340,
        30,
        0,
        0x082E7468,
        60,
        0,
        0x082E75A0,
        70,
        0,
        0x082E768C,
        75,
        1,
        0x082E773C,
        80,
        0,
        0,
        0,
        2,
        0x082E770C,
        0,
        3,
        0x082E7730,
        0,
        0,
    ),
)


PLD_CONFIG_STATE_TABLE = U32TableSpec(
    "pld_config_states",
    0x0962B534,
    (
        0x082E4620,
        0,
        0,
        0x082E46B8,
        30,
        0,
        0x082E495C,
        60,
        0,
        0x082E4AB8,
        80,
        0,
        0,
        0,
        2,
        0x082E4AE8,
        0,
        3,
        0x082E4AF4,
        0,
        0,
    ),
)


PLD_LOAD_MODE_STATE_TABLE = U32TableSpec(
    "pld_load_mode_states",
    0x0962B660,
    (
        0x082E0C88,
        0,
        0,
        0x082E0CC0,
        90,
        0,
        0,
        0,
        2,
        0x082E0CCC,
        0,
        3,
        0x082E0CD8,
        0,
        0,
    ),
)


PLD_BEFORE_STATE_TABLE = U32TableSpec(
    "pld_before_states",
    0x0962B5E8,
    (
        0x082E0B20,
        0,
        0,
        0x082E0BC0,
        90,
        0,
        0,
        0,
        2,
        0x082E0BCC,
        0,
        3,
        0x082E0BD8,
        0,
        0,
    ),
)


PLD_ECU_STATE_TABLE = U32TableSpec(
    "pld_ecu_states",
    0x0962B15C,
    (
        0x082E26B4,
        0,
        0,
        0x082E2794,
        40,
        0,
        0x082E281C,
        70,
        0,
        0x082E2854,
        80,
        1,
        0x082E287C,
        90,
        0,
        0,
        0,
        2,
        0x082E28A4,
        0,
        3,
        0x082E28B0,
        0,
        0,
    ),
)


PLD_AUDIO_STATE_TABLE = U32TableSpec(
    "pld_audio_equalizer_radio_states",
    0x0962B1BC,
    (
        0x082E3898,
        0,
        1,
        0x082E39A8,
        5,
        1,
        0x082E3BB0,
        10,
        1,
        0x082E3C98,
        15,
        1,
        0x082E3D9C,
        80,
        1,
        0x082E3E9C,
        85,
        1,
        0x082E3F18,
        90,
        1,
        0x082E3FC4,
        95,
        1,
        0,
        0,
        2,
        0x082E403C,
        0,
        3,
        0x082E401C,
        0,
        1,
    ),
)


PLD_DISPLAY_STATE_TABLE = U32TableSpec(
    "pld_display_states",
    0x0962B240,
    (
        0x082E97CC,
        0,
        1,
        0x082E9914,
        10,
        1,
        0x082E99F8,
        15,
        1,
        0x082E9AF8,
        80,
        1,
        0x082E9BD8,
        85,
        1,
        0x082E9C50,
        90,
        1,
        0x082E9CFC,
        95,
        1,
        0,
        0,
        2,
        0x082E9D74,
        0,
        3,
        0x082E9D54,
        0,
        1,
    ),
)


PLD_DTV_STATE_TABLE = U32TableSpec(
    "pld_dtv_program_data_states",
    0x0962B2B8,
    (
        0x082E57BC,
        0,
        1,
        0x082E5C24,
        5,
        1,
        0x082E5E1C,
        10,
        1,
        0x082E5F10,
        15,
        1,
        0x082E6034,
        80,
        1,
        0x082E614C,
        85,
        1,
        0x082E61CC,
        90,
        1,
        0x082E627C,
        95,
        1,
        0,
        0,
        2,
        0x082E62F4,
        0,
        3,
        0x082E62D4,
        0,
        1,
    ),
)


PLD_SUBCPU_STATE_TABLE = U32TableSpec(
    "pld_subcpu_states",
    0x0962B33C,
    (
        0x082E84A4,
        0,
        1,
        0x082E8628,
        10,
        1,
        0x082E870C,
        15,
        1,
        0x082E880C,
        80,
        1,
        0x082E88EC,
        85,
        1,
        0x082E8964,
        90,
        1,
        0x082E8A10,
        95,
        1,
        0,
        0,
        2,
        0x082E8A88,
        0,
        3,
        0x082E8A68,
        0,
        1,
    ),
)


PLD_ECU_AFTER_STATE_TABLE = U32TableSpec(
    "pld_ecu_after_states",
    0x0962B3B4,
    (
        0x082E6324,
        0,
        0,
        0x082E639C,
        30,
        1,
        0x082E6408,
        60,
        0,
        0x082E6468,
        90,
        0,
        0,
        0,
        2,
        0x082E6490,
        0,
        3,
        0x082E649C,
        0,
        0,
    ),
)


PLD_AFTER_STATE_TABLE = U32TableSpec(
    "pld_after_states",
    0x0962B624,
    (
        0x082E0BE4,
        0,
        0,
        0x082E0C64,
        90,
        0,
        0,
        0,
        2,
        0x082E0C70,
        0,
        3,
        0x082E0C7C,
        0,
        0,
    ),
)


PLD_CLASSIFIED_STATE_TABLES = (
    PLD_LOAD_MODE_STATE_TABLE,
    PLD_BEFORE_STATE_TABLE,
    PLD_SKIN_STATE_TABLE,
    PLD_BOOT_STATE_TABLE,
    PLD_SPLASH_STATE_TABLE,
    PLD_SPLASH_ONLY_STATE_TABLE,
    PLD_APP_DSP_XTP_STATE_TABLE,
    PLD_ECU_STATE_TABLE,
    PLD_AUDIO_STATE_TABLE,
    PLD_DISPLAY_STATE_TABLE,
    PLD_DTV_STATE_TABLE,
    PLD_SUBCPU_STATE_TABLE,
    PLD_ECU_AFTER_STATE_TABLE,
    PLD_CONFIG_STATE_TABLE,
    PLD_AFTER_STATE_TABLE,
    PLD_LANGUAGE_STATE_TABLE,
)


PLD_MISSING_SOURCE_POLICIES = (
    PldMissingSourcePolicySpec(
        2,
        "SKIN",
        PLD_SKIN_STATE_TABLE,
        "pld_skin_source_probe",
        0x082E28BC,
        8,
        3,
        "source directory absent",
    ),
    PldMissingSourcePolicySpec(
        3,
        "BOT",
        PLD_BOOT_STATE_TABLE,
        "pld_boot_source_probe",
        0x082DED2C,
        8,
        8,
        "source file absent",
    ),
    PldMissingSourcePolicySpec(
        4,
        "SPLASH",
        PLD_SPLASH_STATE_TABLE,
        "pld_splash_source_probe",
        0x082E7050,
        8,
        5,
        "source file absent",
    ),
    PldMissingSourcePolicySpec(
        5,
        "SPLASH_ONLY",
        PLD_SPLASH_ONLY_STATE_TABLE,
        "pld_splash_source_probe",
        0x082E7050,
        8,
        5,
        "source file absent",
    ),
    PldMissingSourcePolicySpec(
        6,
        "APP",
        PLD_APP_DSP_XTP_STATE_TABLE,
        "pld_app_dsp_xtp_source_probe",
        0x082DFB10,
        1,
        3,
        "source file absent",
    ),
    PldMissingSourcePolicySpec(
        7,
        "DSP",
        PLD_APP_DSP_XTP_STATE_TABLE,
        "pld_app_dsp_xtp_source_probe",
        0x082DFB10,
        8,
        3,
        "source file absent",
    ),
    PldMissingSourcePolicySpec(
        8,
        "XTP",
        PLD_APP_DSP_XTP_STATE_TABLE,
        "pld_app_dsp_xtp_source_probe",
        0x082DFB10,
        8,
        3,
        "source file absent",
    ),
    PldMissingSourcePolicySpec(
        9,
        "ECU",
        PLD_ECU_STATE_TABLE,
        "pld_ecu_source_probe",
        0x082E26B4,
        8,
        2,
        "source file open failure other than no medium",
        ("pld_ecu_source_open",),
    ),
    PldMissingSourcePolicySpec(
        10,
        "AUDIO",
        PLD_AUDIO_STATE_TABLE,
        "pld_audio_source_probe",
        0x082E3898,
        8,
        6,
        "source file or directory absent",
        (
            "pld_peripheral_descriptor_file_lookup",
            "pld_peripheral_descriptor_iterator",
        ),
    ),
    PldMissingSourcePolicySpec(
        11,
        "EQU",
        PLD_AUDIO_STATE_TABLE,
        "pld_audio_source_probe",
        0x082E3898,
        8,
        6,
        "source file or directory absent",
        (
            "pld_peripheral_descriptor_file_lookup",
            "pld_peripheral_descriptor_iterator",
        ),
    ),
    PldMissingSourcePolicySpec(
        12,
        "HDRADIO",
        PLD_AUDIO_STATE_TABLE,
        "pld_audio_source_probe",
        0x082E3898,
        8,
        6,
        "source file or directory absent",
        (
            "pld_peripheral_descriptor_file_lookup",
            "pld_peripheral_descriptor_iterator",
        ),
    ),
    PldMissingSourcePolicySpec(
        13,
        "XMRADIO",
        PLD_AUDIO_STATE_TABLE,
        "pld_audio_source_probe",
        0x082E3898,
        8,
        6,
        "source file or directory absent",
        (
            "pld_peripheral_descriptor_file_lookup",
            "pld_peripheral_descriptor_iterator",
        ),
    ),
    PldMissingSourcePolicySpec(
        14,
        "DISP",
        PLD_DISPLAY_STATE_TABLE,
        "pld_display_source_probe",
        0x082E97CC,
        8,
        5,
        "source file or directory absent",
        (
            "pld_peripheral_descriptor_file_lookup",
            "pld_peripheral_descriptor_iterator",
        ),
    ),
    PldMissingSourcePolicySpec(
        15,
        "DTV_PROGRAM",
        PLD_DTV_STATE_TABLE,
        "pld_dtv_source_probe",
        0x082E57BC,
        8,
        6,
        "source file or directory absent",
        (
            "pld_peripheral_descriptor_file_lookup",
            "pld_peripheral_descriptor_iterator",
        ),
    ),
    PldMissingSourcePolicySpec(
        16,
        "DTV_DATA",
        PLD_DTV_STATE_TABLE,
        "pld_dtv_source_probe",
        0x082E57BC,
        8,
        6,
        "source file or directory absent",
        (
            "pld_peripheral_descriptor_file_lookup",
            "pld_peripheral_descriptor_iterator",
        ),
    ),
    PldMissingSourcePolicySpec(
        17,
        "SUBCPU",
        PLD_SUBCPU_STATE_TABLE,
        "pld_subcpu_source_probe",
        0x082E84A4,
        8,
        5,
        "source file or directory absent, or disabled SUB_CPU upload flag",
        (
            "pld_peripheral_descriptor_file_lookup",
            "pld_peripheral_descriptor_iterator",
        ),
    ),
    PldMissingSourcePolicySpec(
        19,
        "CNF",
        PLD_CONFIG_STATE_TABLE,
        "pld_config_source_probe",
        0x082E4620,
        8,
        3,
        "source file absent",
    ),
    PldMissingSourcePolicySpec(
        21,
        "LANG",
        PLD_LANGUAGE_STATE_TABLE,
        "language_stage",
        0x082E04FC,
        8,
        3,
        "source directory or LANGVER.DAT absent",
    ),
)


PLD_ADDITIONAL_SOURCE_FAILURE_OUTCOMES = (
    PldSourceFailureOutcomeSpec(
        9,
        "ECU_NO_MEDIUM",
        0x082E26B4,
        "source open reports no medium",
        1,
        6,
    ),
)


PLD_CONTROL_COMPONENTS = (
    PldControlComponentSpec(
        0,
        "LOAD_MODE",
        PLD_LOAD_MODE_STATE_TABLE,
        "pld_load_mode_control_entry",
        0x082E0C88,
        "establish loading mode before component scheduling",
    ),
    PldControlComponentSpec(
        1,
        "BEFORE",
        PLD_BEFORE_STATE_TABLE,
        "pld_before_control_entry",
        0x082E0B20,
        "perform pre-update control transfers",
    ),
    PldControlComponentSpec(
        18,
        "ECU_AFTER",
        PLD_ECU_AFTER_STATE_TABLE,
        "pld_ecu_after_control_entry",
        0x082E6324,
        "wait for and finalize background ECU loading",
    ),
    PldControlComponentSpec(
        20,
        "AFTER",
        PLD_AFTER_STATE_TABLE,
        "pld_after_control_entry",
        0x082E0BE4,
        "remove the old control-unit directory after component loading",
    ),
)


PLD_LOGICAL_PATH_CAPACITY_BYTES = 0x100
PLD_ENUMERATION_BUFFER_BYTES = 0x130
PLD_CONTAINER_SEGMENT_COUNT_OFFSET = 0x40
PLD_CONTAINER_SEGMENT_TABLE_OFFSET = 0x50
PLD_CONTAINER_SEGMENT_RECORD_BYTES = 0x20
PLD_CONTAINER_SEGMENT_OFFSET_FIELD = 0
PLD_CONTAINER_SEGMENT_SIZE_FIELD = 4
PLD_CONTAINER_MINIMUM_SEGMENTS = 1
PLD_CONTAINER_MAXIMUM_SEGMENTS = 128
PLD_CONTAINER_TRAILING_CHECKSUM_BYTES = 4

PLD_PATH_SELECTORS = (
    PldPathSelectorSpec(0x11, "ECU_UP", 0x082DD19C, ("ECU_UP",)),
    PldPathSelectorSpec(0x12, "AUDIO_ROOT", 0x082DD1BA, ("ECU_UP", "AUDIO")),
    PldPathSelectorSpec(
        0x13,
        "AUDIO_PROGRAM",
        0x082DD1DA,
        ("ECU_UP", "AUDIO", "PROG"),
    ),
    PldPathSelectorSpec(
        0x14,
        "AUDIO_EQUALIZER",
        0x082DD200,
        ("ECU_UP", "AUDIO", "EQU"),
    ),
    PldPathSelectorSpec(
        0x15,
        "AUDIO_HD_RADIO",
        0x082DD226,
        ("ECU_UP", "AUDIO", "HDRADIO"),
    ),
    PldPathSelectorSpec(
        0x16,
        "AUDIO_XM_RADIO",
        0x082DD24C,
        ("ECU_UP", "AUDIO", "XMRADIO"),
    ),
    PldPathSelectorSpec(0x17, "DISPLAY", 0x082DD272, ("ECU_UP", "DISP")),
    PldPathSelectorSpec(0x18, "DTV_ROOT", 0x082DD308, ("ECU_UP", "DTV")),
    PldPathSelectorSpec(
        0x19,
        "DTV_PROGRAM",
        0x082DD328,
        ("ECU_UP", "DTV", "PROG"),
    ),
    PldPathSelectorSpec(
        0x1A,
        "DTV_DATA",
        0x082DD34E,
        ("ECU_UP", "DTV", "DATA"),
    ),
    PldPathSelectorSpec(0x1B, "SUB_CPU", 0x082DD374, ("ECU_UP", "SUB_CPU")),
    PldPathSelectorSpec(0x1C, "DVD_MEC", 0x082DD394, ("ECU_UP", "DVD_MEC")),
    PldPathSelectorSpec(0x1D, "BTFW", 0x082DD3B4, ("ECU_UP", "BTFW")),
)

MAGIC_LOADING_DIRECTORY_SELECTORS = (
    PldPathSelectorSpec(0x50, "FAMILY_ROOT", 0x082DD176, ()),
    PldPathSelectorSpec(0x0C, "APP_DIRECTORY", 0x082DD084, ("APP",)),
    PldPathSelectorSpec(0x0D, "DSP_DIRECTORY", 0x082DD0A4, ("DSP",)),
    PldPathSelectorSpec(0x0E, "XTP_DIRECTORY", 0x082DD0C4, ("XTP",)),
)

PLD_PERIPHERAL_COMPONENTS = (
    PldPeripheralComponentSpec(
        10,
        "AUDIO",
        0x13,
        "pld_audio_descriptor_constructor",
        "pld_audio_container_validator",
        1,
        0x11,
        ("audio unit connection must be present",),
        "A matching six-character hexadecimal unit version skips upload; a mismatch uploads.",
        "pld_audio_version_handshake",
    ),
    PldPeripheralComponentSpec(
        11,
        "EQU",
        0x14,
        "pld_audio_descriptor_constructor",
        "pld_audio_container_validator",
        2,
        0x11,
        ("audio unit connection must be present",),
        "The shared handshake has no pre-upload equality branch for this component.",
    ),
    PldPeripheralComponentSpec(
        12,
        "HDRADIO",
        0x15,
        "pld_audio_descriptor_constructor",
        "pld_audio_container_validator",
        5,
        0x11,
        ("audio unit connection must be present",),
        "The shared handshake has no pre-upload equality branch for this component.",
    ),
    PldPeripheralComponentSpec(
        13,
        "XMRADIO",
        0x16,
        "pld_audio_descriptor_constructor",
        "pld_audio_container_validator",
        6,
        0x13,
        ("audio unit connection must be present",),
        "A matching six-character hexadecimal unit version skips upload; a mismatch uploads.",
        "pld_audio_version_handshake",
    ),
    PldPeripheralComponentSpec(
        14,
        "DISP",
        0x17,
        "pld_display_descriptor_constructor",
        "pld_display_container_validator",
        0,
        None,
        (
            "display connection query (3, 0) must return 1",
            "display UnitID query (3, 1) must have high nibble 0x5",
        ),
        "The first two source bytes are compared with the unit version; equality skips and mismatch uploads.",
        "pld_display_version_gate",
    ),
    PldPeripheralComponentSpec(
        15,
        "DTV_PROGRAM",
        0x19,
        "pld_dtv_descriptor_constructor",
        "pld_dtv_container_validator",
        1,
        None,
        ("DTV unit connection must be present",),
        "No pre-upload source-versus-unit version comparison is present in the entry path.",
    ),
    PldPeripheralComponentSpec(
        16,
        "DTV_DATA",
        0x1A,
        "pld_dtv_descriptor_constructor",
        "pld_dtv_container_validator",
        3,
        None,
        ("DTV unit connection must be present",),
        "No pre-upload source-versus-unit version comparison is present in the entry path.",
    ),
    PldPeripheralComponentSpec(
        17,
        "SUBCPU",
        0x1B,
        "pld_subcpu_descriptor_constructor",
        "pld_subcpu_container_validator",
        0,
        None,
        (
            "configuration selector 0x19 must enable SUB_CPU upload with byte value 1",
            "SUB_CPU connection query (1, 0) must return 1",
        ),
        "The first two source bytes are compared with the unit version; equality skips and mismatch uploads.",
        "pld_subcpu_version_gate",
    ),
)


PLD_FLASH_FULL_SEQUENCE = U32TableSpec(
    "pld_flash_skin_boot_splash_sequence",
    0x0962BB50,
    (5, 0x0962BA9C, 6, 0x0962BAC0, 7, 0x0962BAE4),
)
PLD_FLASH_BOOT_SPLASH_SEQUENCE = U32TableSpec(
    "pld_flash_boot_splash_sequence",
    0x0962BB68,
    (6, 0x0962BAC0, 7, 0x0962BAE4),
)
PLD_FLASH_SPLASH_ONLY_SEQUENCE = U32TableSpec(
    "pld_flash_splash_only_sequence",
    0x0962BB78,
    (8, 0x0962BB08),
)
PLD_FLASH_MODE_SEQUENCES = (
    PldModeSequenceSpec(0, PLD_FLASH_FULL_SEQUENCE),
    PldModeSequenceSpec(1, PLD_FLASH_FULL_SEQUENCE),
    PldModeSequenceSpec(2, PLD_FLASH_FULL_SEQUENCE),
    PldModeSequenceSpec(3, PLD_FLASH_BOOT_SPLASH_SEQUENCE),
    PldModeSequenceSpec(4, None),
    PldModeSequenceSpec(5, PLD_FLASH_SPLASH_ONLY_SEQUENCE),
)
PLD_FLASH_MODE_DIRECTORY = U32TableSpec(
    "pld_flash_mode_directory",
    0x0962BB80,
    tuple(
        value
        for mode in PLD_FLASH_MODE_SEQUENCES
        for value in (
            0 if mode.sequence is None else mode.sequence.address,
            0 if mode.sequence is None else len(mode.sequence.values) * 4,
        )
    ),
)


PLD_NAVI_FULL_SEQUENCE = U32TableSpec(
    "pld_navi_full_sequence",
    0x0962BCAC,
    (
        10,
        0x0962BBB0,
        11,
        0x0962BBD4,
        12,
        0x0962BBF8,
        13,
        0x0962BC1C,
        14,
        0x0962BC40,
        15,
        0x0962BC40,
        16,
        0x0962BC40,
        17,
        0x0962BC40,
        18,
        0x0962BC40,
        19,
        0x0962BC40,
        20,
        0x0962BC40,
        21,
        0x0962BC40,
        22,
        0x0962BC64,
        23,
        0x0962BC88,
    ),
)
PLD_NAVI_ECU_SEQUENCE = U32TableSpec(
    "pld_navi_ecu_sequence",
    0x0962BD1C,
    (
        13,
        0x0962BC1C,
        14,
        0x0962BC40,
        15,
        0x0962BC40,
        16,
        0x0962BC40,
        17,
        0x0962BC40,
        18,
        0x0962BC40,
        19,
        0x0962BC40,
        20,
        0x0962BC40,
        21,
        0x0962BC40,
        22,
        0x0962BC64,
    ),
)
PLD_NAVI_ECU_SEQUENCE_MODE_3 = U32TableSpec(
    "pld_navi_ecu_sequence_mode_3",
    0x0962BD6C,
    PLD_NAVI_ECU_SEQUENCE.values,
)
PLD_NAVI_ECU_ONLY_SEQUENCE = U32TableSpec(
    "pld_navi_ecu_only_sequence",
    0x0962BDBC,
    (13, 0x0962BC1C, 22, 0x0962BC64),
)
PLD_NAVI_MODE_SEQUENCES = (
    PldModeSequenceSpec(0, PLD_NAVI_FULL_SEQUENCE),
    PldModeSequenceSpec(1, PLD_NAVI_ECU_SEQUENCE),
    PldModeSequenceSpec(2, PLD_NAVI_FULL_SEQUENCE),
    PldModeSequenceSpec(3, PLD_NAVI_ECU_SEQUENCE_MODE_3),
    PldModeSequenceSpec(4, PLD_NAVI_ECU_ONLY_SEQUENCE),
    PldModeSequenceSpec(5, None),
)
PLD_NAVI_MODE_DIRECTORY = U32TableSpec(
    "pld_navi_mode_directory",
    0x0962BDCC,
    tuple(
        value
        for mode in PLD_NAVI_MODE_SEQUENCES
        for value in (
            0 if mode.sequence is None else mode.sequence.address,
            0 if mode.sequence is None else len(mode.sequence.values) * 4,
        )
    ),
)


PLD_MAIN_MODE_0_SEQUENCE = U32TableSpec(
    "pld_main_mode_0_sequence",
    0x0962BEB0,
    (
        3,
        0x0962BDFC,
        4,
        0x0962BE20,
        9,
        0x0962BE44,
        24,
        0x0962BE68,
        25,
        0x0962BE8C,
    ),
)
PLD_MAIN_MODE_1_SEQUENCE = U32TableSpec(
    "pld_main_mode_1_sequence",
    0x0962BED8,
    (9, 0x0962BE44),
)
PLD_MAIN_MODE_2_SEQUENCE = U32TableSpec(
    "pld_main_mode_2_sequence",
    0x0962BEE0,
    (
        3,
        0x0962BDFC,
        9,
        0x0962BE44,
        4,
        0x0962BE20,
        24,
        0x0962BE68,
        25,
        0x0962BE8C,
    ),
)
PLD_MAIN_MODE_3_SEQUENCE = U32TableSpec(
    "pld_main_mode_3_sequence",
    0x0962BF08,
    (4, 0x0962BE20, 9, 0x0962BE44),
)
PLD_MAIN_MODE_4_SEQUENCE = U32TableSpec(
    "pld_main_mode_4_sequence",
    0x0962BF18,
    (9, 0x0962BE44),
)
PLD_MAIN_MODE_5_SEQUENCE = U32TableSpec(
    "pld_main_mode_5_sequence",
    0x0962BF20,
    (4, 0x0962BE20),
)
PLD_MAIN_MODE_SEQUENCES = (
    PldModeSequenceSpec(0, PLD_MAIN_MODE_0_SEQUENCE),
    PldModeSequenceSpec(1, PLD_MAIN_MODE_1_SEQUENCE),
    PldModeSequenceSpec(2, PLD_MAIN_MODE_2_SEQUENCE),
    PldModeSequenceSpec(3, PLD_MAIN_MODE_3_SEQUENCE),
    PldModeSequenceSpec(4, PLD_MAIN_MODE_4_SEQUENCE),
    PldModeSequenceSpec(5, PLD_MAIN_MODE_5_SEQUENCE),
)
PLD_MAIN_MODE_DIRECTORY = U32TableSpec(
    "pld_main_mode_directory",
    0x0962BF28,
    tuple(
        value
        for mode in PLD_MAIN_MODE_SEQUENCES
        for value in (
            0 if mode.sequence is None else mode.sequence.address,
            0 if mode.sequence is None else len(mode.sequence.values) * 4,
        )
    ),
)


PLD_SEQUENCE_LITERALS = (
    LiteralSpec("pld_component_handler_table_pointer", 0x082D997C, 4, 0x0962B69C),
    LiteralSpec("pld_boot_state_table_pointer", 0x082DA2B4, 4, 0x0962B024),
    LiteralSpec("pld_app_dsp_xtp_state_table_pointer", 0x082DA364, 4, 0x0962B0B4),
    LiteralSpec("pld_language_state_table_pointer", 0x082DA784, 4, 0x0962B108),
    LiteralSpec("pld_skin_state_table_pointer", 0x082DA834, 4, 0x0962B408),
    LiteralSpec("pld_splash_state_table_pointer", 0x082DA8E4, 4, 0x0962B45C),
    LiteralSpec("pld_splash_only_state_table_pointer", 0x082DA994, 4, 0x0962B4C8),
    LiteralSpec("pld_config_state_table_pointer", 0x082DAA44, 4, 0x0962B534),
    LiteralSpec("pld_flash_mode_directory_pointer", 0x082DBDC4, 4, 0x0962BB80),
    LiteralSpec("pld_navi_mode_directory_pointer", 0x082DC060, 4, 0x0962BDCC),
    LiteralSpec("pld_main_mode_directory_pointer", 0x082DC2FC, 4, 0x0962BF28),
    LiteralSpec("pld_component_result_skip_predicate", 0x082DE3AC, 4, 0x082DE2E8),
    LiteralSpec("pld_app_dsp_xtp_source_open", 0x082DFBA4, 4, 0x082E170C),
)


USB_STATE_TABLES = (
    U32TableSpec("media_type", 0x09FE3B10, (0x0B, 0x08, 0x09, 0x0A)),
    U32TableSpec("recognition_status", 0x09FE3B58, (0x00, 0x01, 0x02, 0x10)),
    U32TableSpec("warning", 0x09FE3B68, (0x02, 0x04, 0x0E, 0x00)),
)


PLD_BACKGROUND_ECU_DEFAULT_RECORDS = U32TableSpec(
    "pld_background_ecu_default_records",
    0x09F74ABC,
    (0, 0x1C, 0, 0x1D),
)
PLD_BACKGROUND_ECU_ALTERNATE_RECORDS = U32TableSpec(
    "pld_background_ecu_alternate_records",
    0x09F74ACC,
    PLD_BACKGROUND_ECU_DEFAULT_RECORDS.values,
)


DVD_RECOGNITION_STATUS_TABLE = U32TableSpec(
    "dvd_recognition_status_values",
    0x09F7F1B0,
    (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x00),
)


DVD_MECHANISM_HANDLER_TABLE = U32TableSpec(
    "dvd_mechanism_status_handlers",
    0x09F7F278,
    (
        0x0847FF54,
        0x0847FF60,
        0x0847FFB4,
        0x084800A4,
        0x084800F8,
        0x08480218,
        0x084802E0,
        0x0848039C,
        0x084803F0,
        0x08480444,
        0x08480498,
    ),
)


STRING_SPECS = (
    StringSpec("task_sys_prgrd", "task", 0x013A4A60, "SYS_prgrd"),
    StringSpec("task_pld_mgr", "task", 0x013A4A6C, "PLD_Mgr"),
    StringSpec("task_pld_exe", "task", 0x013A4A74, "PLD_Exe"),
    StringSpec(
        "package_attribute",
        "package_probe",
        0x016279AC,
        ZZATTRIB_PATH,
    ),
    StringSpec(
        "package_app_directory",
        "package_probe",
        0x016279C8,
        APP_PACKAGE_PATH,
    ),
    StringSpec("installed_app_release", "app_release", 0x00000160, "X2J92044"),
    StringSpec(
        "sys_load_status_fpass",
        "app_release",
        0x016278BC,
        "  fpass  : %s\n",
    ),
    StringSpec(
        "sys_load_status_cond1",
        "app_release",
        0x016278CC,
        "    data->cond1    : %s\n",
    ),
    StringSpec(
        "sys_load_status_ver_text",
        "app_release",
        0x016278E8,
        "    data->ver_text : %s\n",
    ),
    StringSpec(
        "sys_load_status_sum",
        "app_release",
        0x01627904,
        "    data->sum      : 0x%x\n",
    ),
    StringSpec("package_family_directory", "package_probe", 0x01627A90, "/ZZPROG/X2J"),
    StringSpec("package_root", "package_probe", 0x0162A968, "/ZZPROG"),
    StringSpec(
        "program_disc_metadata_path",
        "program_disc",
        0x01741F28,
        "/MMAIN001.DAT",
    ),
    StringSpec("program_disc_user_marker", "program_disc", 0x016A1518, "XANAVI"),
    StringSpec(
        "diagnostic_dvd",
        "diagnostic_media",
        0x0162A874,
        "dev_no -> 1: compair check with program in DVD\n",
    ),
    StringSpec(
        "diagnostic_cf",
        "diagnostic_media",
        0x0162A8A4,
        "          2: compair check with program in CF\n",
    ),
    StringSpec(
        "drive_info_type_dvd",
        "drive_info_type",
        0x01669424,
        "+++ DVD DRIVE +++ \n",
    ),
    StringSpec(
        "drive_info_type_cf",
        "drive_info_type",
        0x01669438,
        "+++ CF DRIVE +++ \n",
    ),
    StringSpec(
        "drive_info_type_hdd",
        "drive_info_type",
        0x0166944C,
        "+++ HDD DRIVE +++ \n",
    ),
    StringSpec(
        "drive_info_type_usb",
        "drive_info_type",
        0x01669460,
        "+++ USB DRIVE +++ \n",
    ),
    StringSpec(
        "drive_info_status_recogway",
        "drive_info_status",
        0x01669474,
        "RECOGWAY",
    ),
    StringSpec(
        "drive_info_status_recogcomp",
        "drive_info_status",
        0x01669494,
        "RECOGCOMP",
    ),
    StringSpec(
        "drive_info_status_ejectway",
        "drive_info_status",
        0x016694B4,
        "EJECTWAY",
    ),
    StringSpec(
        "drive_info_status_chacking",
        "drive_info_status",
        0x016694D4,
        "CHACKING",
    ),
    StringSpec(
        "drive_info_status_nodisc",
        "drive_info_status",
        0x016694F4,
        "NODISC",
    ),
    StringSpec(
        "drive_info_status_loadingway",
        "drive_info_status",
        0x01669514,
        "LOADINGWAY",
    ),
    StringSpec(
        "drive_info_status_stop",
        "drive_info_status",
        0x01669534,
        "STOP",
    ),
    StringSpec(
        "drive_info_status_recogreloadway",
        "drive_info_status",
        0x01669554,
        "RECOGRELOADWAY",
    ),
    StringSpec(
        "usb_manager_data_volume_error",
        "usb_storage",
        0x0185666C,
        "ERROR: USB_MgrObj_init getObjID error. rc=%d\n",
    ),
    StringSpec(
        "map_update_dvd_object_error",
        "data_volume_media",
        0x01C450AC,
        "MUM_C:getObjID DVD Failed.",
    ),
    StringSpec(
        "map_update_usb_object_error",
        "data_volume_media",
        0x01C450C8,
        "MUM_C:getObjID USB Failed.",
    ),
    StringSpec(
        "map_update_hdd_object_error",
        "data_volume_media",
        0x01C450E4,
        "MUM_C:getObjID HDD Failed.",
    ),
    StringSpec(
        "map_update_usb_start",
        "usb_storage",
        0x01C465A0,
        " 2   call MUM_Main_startUpdate(USB)\n",
    ),
    StringSpec(
        "usb_mass_storage_task",
        "usb_storage",
        0x016C2B30,
        "USB2_mscd",
    ),
    StringSpec(
        "usb_mount_entry",
        "usb_storage",
        0x01F81C14,
        "catFsUsbMount2",
    ),
    StringSpec(
        "usb_volume_mount_entry",
        "usb_storage",
        0x01F81C90,
        "catFsUsbVolumeMount",
    ),
    StringSpec("usb_edfs_logical_root", "usb_bootstrap", 0x016C0128, "/x"),
    StringSpec(
        "usb_mount_device_prefix",
        "usb_bootstrap",
        0x016C3378,
        "/usb",
    ),
    StringSpec("usb_path_format", "usb_bootstrap", 0x01856A74, "%s/%s"),
    StringSpec("usb_manager_logical_root", "usb_bootstrap", 0x01856A7C, "/x"),
    StringSpec(
        "usb_debug_marker_filename",
        "usb_bootstrap",
        0x01856A80,
        "UsbDebugStart.ivanaX",
    ),
    StringSpec("usb_cic_path", "usb_bootstrap", 0x01856AD0, "/x/CIC"),
    StringSpec(
        "usb_userdata_path_upper",
        "usb_bootstrap",
        0x01856B04,
        "/x/USERDATA",
    ),
    StringSpec(
        "usb_userdata_path_lower",
        "usb_bootstrap",
        0x01856B10,
        "/x/userdata",
    ),
    StringSpec("pldck_command", "pldck", 0x01F4EA98, "pldck"),
    StringSpec(
        "pldck_usage",
        "pldck",
        0x0162A84D,
        "usage: pldck <dev_no> <id> <prg_no>\n\n",
    ),
    StringSpec(
        "pldck_boot_area",
        "pldck",
        0x0162A8D8,
        "id     -> 1: compair check BOOT area\n",
    ),
    StringSpec(
        "pldck_program_number",
        "pldck",
        0x0162A900,
        "prg_no -> x: choose program number\n",
    ),
    StringSpec("boot_stage_source", "boot_stage", 0x01628BF0, "/dev1/X2J/BOT/"),
    StringSpec(
        "boot_stage_splash_source",
        "boot_stage",
        0x01628C00,
        "/dev1/X2J/SKIN/SPLASH/",
    ),
    StringSpec(
        "boot_stage_hdd_to_flash",
        "boot_stage",
        0x01628920,
        ">> boot program load start.[HDD to FLASH].\n",
    ),
    StringSpec(
        "boot_stage_usb_loader_name",
        "boot_stage",
        0x01628A26,
        " PUD_PromUSBLoader ram_size=0x%08x\n",
    ),
    StringSpec(
        "boot_stage_delete_tree_error",
        "boot_stage",
        0x01628A78,
        ">> SYS_Fs_deltree error\n",
    ),
    StringSpec("boot_stage_undeleted", "boot_stage", 0x01628A94, "(UNDEL)\n"),
    StringSpec(
        "boot_stage_flash_usb_same",
        "boot_stage",
        0x01628C18,
        "\n Flash and USB boot program same.\n",
    ),
    StringSpec(
        "boot_stage_complete",
        "boot_stage",
        0x01628C3C,
        "\n boot program load is completed.\n\n",
    ),
    StringSpec(
        "boot_stage_load_failure",
        "boot_stage",
        0x01628C60,
        "\n >> boot program load Fail.\n",
    ),
    StringSpec(
        "boot_stage_erase_failure",
        "boot_stage",
        0x01628C80,
        " >> erase Fail.\n",
    ),
    StringSpec(
        "boot_stage_write_failure",
        "boot_stage",
        0x01628C94,
        " >> program write Fail.\n",
    ),
    StringSpec(
        "boot_stage_completion_write_failure",
        "boot_stage",
        0x01628CB0,
        " >> CMPL write Fail.\n",
    ),
    StringSpec("state_end", "state", 0x0162A520, "DPLD_MGR_LOCAL_STS_END"),
    StringSpec("state_lang", "state", 0x0162A538, "DPLD_MGR_LOCAL_STS_LANG_PROG"),
    StringSpec("state_after", "state", 0x0162A558, "DPLD_MGR_LOCAL_STS_AFTER_PROC"),
    StringSpec("state_config", "state", 0x0162A578, "DPLD_MGR_LOCAL_STS_CNF_PROG"),
    StringSpec("state_ecu_after", "state", 0x0162A594, "DPLD_MGR_LOCAL_STS_ECU_AF_PROG"),
    StringSpec("state_subcpu", "state", 0x0162A5B4, "DPLD_MGR_LOCAL_STS_SUBCPU_PROG"),
    StringSpec("state_dtv_data", "state", 0x0162A5D4, "DPLD_MGR_LOCAL_STS_DTV_DATA"),
    StringSpec("state_dtv_program", "state", 0x0162A5F0, "DPLD_MGR_LOCAL_STS_DTV_PROG"),
    StringSpec("state_display", "state", 0x0162A60C, "DPLD_MGR_LOCAL_STS_DISP_PROG"),
    StringSpec("state_xmradio", "state", 0x0162A62C, "DPLD_MGR_LOCAL_STS_XMRADIO_PROG"),
    StringSpec("state_hdradio", "state", 0x0162A64C, "DPLD_MGR_LOCAL_STS_HDRADIO_PROG"),
    StringSpec("state_equalizer", "state", 0x0162A66C, "DPLD_MGR_LOCAL_STS_EQU_PROG"),
    StringSpec("state_audio", "state", 0x0162A688, "DPLD_MGR_LOCAL_STS_AUDIO_PROG"),
    StringSpec("state_ecu", "state", 0x0162A6A8, "DPLD_MGR_LOCAL_STS_ECU_PROG"),
    StringSpec("state_xtp", "state", 0x0162A6C4, "DPLD_MGR_LOCAL_STS_XTP_PROG"),
    StringSpec("state_dsp", "state", 0x0162A6E0, "DPLD_MGR_LOCAL_STS_DSP_PROG"),
    StringSpec("state_app", "state", 0x0162A6FC, "DPLD_MGR_LOCAL_STS_APP_PROG"),
    StringSpec("state_navigation", "state", 0x0162A718, "DPLD_MGR_LOCAL_STS_NAVI_PROG"),
    StringSpec("state_splash_only", "state", 0x0162A738, "DPLD_MGR_LOCAL_STS_SPLASH_ONLY_PROG"),
    StringSpec("state_splash", "state", 0x0162A75C, "DPLD_MGR_LOCAL_STS_SPLASH_PROG"),
    StringSpec("state_boot", "state", 0x0162A77C, "DPLD_MGR_LOCAL_STS_BOT_PROG"),
    StringSpec("state_skin", "state", 0x0162A798, "DPLD_MGR_LOCAL_STS_SKIN_PROG"),
    StringSpec("state_flash", "state", 0x0162A7B8, "DPLD_MGR_LOCAL_STS_FLASH_PROG"),
    StringSpec("state_before", "state", 0x0162A7D8, "DPLD_MGR_LOCAL_STS_BEFORE_PROC"),
    StringSpec("state_loading", "state", 0x0162A7F8, "DPLD_MGR_LOCAL_STS_LOADING"),
    StringSpec("state_load_mode", "state", 0x0162A814, "DPLD_MGR_LOCAL_STS_LOAD_MODE"),
    StringSpec("state_init", "state", 0x0162A834, "DPLD_MGR_LOCAL_STS_INIT"),
    StringSpec("pld_path_format_two", "pld_path", 0x0162AF6C, "%s/%s"),
    StringSpec("pld_path_ecu_up", "pld_path", 0x0162AF74, "ECU_UP"),
    StringSpec("pld_path_format_three", "pld_path", 0x0162AF7C, "%s/%s/%s"),
    StringSpec("pld_path_audio", "pld_path", 0x0162AF88, "AUDIO"),
    StringSpec("pld_path_format_four", "pld_path", 0x0162AF90, "%s/%s/%s/%s"),
    StringSpec("pld_path_program", "pld_path", 0x0162AF9C, "PROG"),
    StringSpec("pld_path_equalizer", "pld_path", 0x0162AFA4, "EQU"),
    StringSpec("pld_path_hd_radio", "pld_path", 0x0162AFA8, "HDRADIO"),
    StringSpec("pld_path_xm_radio", "pld_path", 0x0162AFB0, "XMRADIO"),
    StringSpec("pld_path_display", "pld_path", 0x0162AFB8, "DISP"),
    StringSpec("pld_path_dtv", "pld_path", 0x0162AFC0, "DTV"),
    StringSpec("pld_path_data", "pld_path", 0x0162AFC4, "DATA"),
    StringSpec("pld_path_sub_cpu", "pld_path", 0x0162AFCC, "SUB_CPU"),
    StringSpec("pld_path_dvd_mec", "pld_path", 0x0162AFD4, "DVD_MEC"),
    StringSpec("pld_path_btfw", "pld_path", 0x0162AFDC, "BTFW"),
    StringSpec(
        "dvd_update_source_opener_name",
        "dedicated_peripheral_update",
        0x016ACB90,
        "IOM_MecUpdate_startUpdate",
    ),
    StringSpec(
        "dvd_update_writer_name",
        "dedicated_peripheral_update",
        0x016ACBEC,
        "IOM_MecUpdate_writeFirm",
    ),
    StringSpec(
        "btfw_start_request_name",
        "dedicated_peripheral_update",
        0x01EF3F9C,
        ">>> mgr_bt_mtx_firm_write_start_req <<<\n",
    ),
    StringSpec(
        "btfw_debug_start_request_name",
        "dedicated_peripheral_update",
        0x01EF3FC8,
        ">>> mgr_bt_mtx_firm_write_start_req(MGR_BT_FIRM_DEBUG) <<<\n",
    ),
    StringSpec(
        "btfw_standard_start_request_name",
        "dedicated_peripheral_update",
        0x01EF4004,
        ">>> mgr_bt_mtx_firm_write_start_req(MGR_BT_FIRM_STANDARD) <<<\n",
    ),
    StringSpec(
        "btfw_orchestrator_result_name",
        "dedicated_peripheral_update",
        0x01EF4044,
        "mgr_bt_cmn_uf_start = %s\n",
    ),
    StringSpec(
        "btfw_completion_result_name",
        "dedicated_peripheral_update",
        0x01EF4060,
        "SYS_Load_endEcu = %s\n",
    ),
    StringSpec("staging_directory_app", "staging_directory", 0x0162AEE4, "APP"),
    StringSpec("staging_directory_dsp", "staging_directory", 0x0162AF00, "DSP"),
    StringSpec("staging_directory_xtp", "staging_directory", 0x0162AF1C, "XTP"),
    StringSpec("app_active", "staging_name", 0x0162AEE8, "APP.BIN"),
    StringSpec("app_backup", "staging_name", 0x0162AEF0, "APP.BAK"),
    StringSpec("app_temporary", "staging_name", 0x0162AEF8, "APP.TMP"),
    StringSpec("dsp_active", "staging_name", 0x0162AF04, "DSP.BIN"),
    StringSpec("dsp_backup", "staging_name", 0x0162AF0C, "DSP.BAK"),
    StringSpec("dsp_temporary", "staging_name", 0x0162AF14, "DSP.TMP"),
    StringSpec("xtp_active", "staging_name", 0x0162AF20, "XTP.BIN"),
    StringSpec("xtp_backup", "staging_name", 0x0162AF28, "XTP.BAK"),
    StringSpec("xtp_temporary", "staging_name", 0x0162AF30, "XTP.TMP"),
    StringSpec("language_active", "staging_name", 0x0162AF58, "LANG"),
    StringSpec("language_temporary", "staging_name", 0x0162AF60, "LANG_TMP"),
    StringSpec("skin_active", "staging_name", 0x0162AFE4, "SKIN"),
    StringSpec("skin_temporary", "staging_name", 0x0162AFEC, "SKIN_TMP"),
    StringSpec("boot_directory", "flash_bridge", 0x0162AF38, "BOT"),
    StringSpec("boot_active", "flash_bridge", 0x0162AF3C, "BOT.BIN"),
    StringSpec("splash_directory", "flash_bridge", 0x0162AFF8, "SPLASH"),
    StringSpec("splash_type_prefix", "flash_bridge", 0x0162B000, "TYPE"),
    StringSpec("splash_type_format", "flash_bridge", 0x0162AE80, "%s%d"),
    StringSpec("pld_temporary", "staging_name", 0x0162B008, "PLD_TMP"),
    StringSpec("loading_journal", "journal", 0x0162B1B0, "LOADING.DAT"),
    StringSpec(
        "loading_journal_absolute",
        "journal",
        0x0162B1BC,
        LOADING_JOURNAL_PATH,
    ),
    StringSpec(
        "recovery_boot_image",
        "loading_recovery",
        0x0162B020,
        "/X2J/BOT/BOT.BIN",
    ),
    StringSpec(
        "recovery_ecu_directory",
        "loading_recovery",
        0x0162B040,
        "/X2J/ECU_UP",
    ),
    StringSpec(
        "recovery_dvd_mechanism_directory",
        "loading_recovery",
        0x0162B04C,
        "/X2J/ECU_UP/DVD_MEC",
    ),
    StringSpec("loading_default_family", "loading_mode", 0x0162B494, "X2J"),
    StringSpec(
        "normal_loading_mode",
        "loading_mode",
        0x0162B4C8,
        "Normal loading Mode. [%s]\n",
    ),
    StringSpec(
        "magic_loading_mode",
        "loading_mode",
        0x0162B4E4,
        "Magic loading Mode. [%s] -> [%s]\n",
    ),
    StringSpec(
        "language_version_mismatch",
        "language",
        0x0162BE50,
        "LANGVER.DAT: version is not match\n",
    ),
    StringSpec(
        "language_version_match",
        "language",
        0x0162BE74,
        "LANGVER.DAT: version match\n",
    ),
    StringSpec(
        "language_version_absent",
        "language",
        0x0162BE90,
        "no LANGVER.DAT exist\n",
    ),
    StringSpec("language_version_filename", "language", 0x0162BEDC, "LANGVER.DAT"),
    StringSpec(
        "language_version_trace",
        "language",
        0x0162BF0C,
        "prg_ver(APP)[%s] : new_ver(LANGVER)[%s]\n",
    ),
    StringSpec("language_wildcard", "language", 0x0162BF38, "*"),
)


LANGUAGE_STAGE_POINTER_OFFSET = 0x01629108
LANGUAGE_STAGE_POINTER_ADDRESS = 0x0962B108
LANGUAGE_STAGE_HANDLER_ADDRESS = 0x082E04FC


def verify_region(data: bytes, mapping: AddressMap, spec: RegionSpec) -> dict[str, Any]:
    offset = mapping.address_to_offset(spec.address, spec.size_bytes)
    actual = hashlib.sha256(data[offset : offset + spec.size_bytes]).hexdigest()
    if actual != spec.sha256:
        raise AppImageError(
            f"region mismatch for {spec.identifier}: expected {spec.sha256}, got {actual}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "size_bytes": spec.size_bytes,
        "sha256": actual,
    }


def verify_literal(data: bytes, mapping: AddressMap, spec: LiteralSpec) -> dict[str, Any]:
    offset = mapping.address_to_offset(spec.address, spec.width)
    if spec.width == 1:
        actual = data[offset]
    elif spec.width == 2:
        actual = read_u16(data, offset)
    elif spec.width == 4:
        actual = read_u32(data, offset)
    else:
        raise AppImageError(
            f"unsupported literal width for {spec.identifier}: {spec.width}"
        )
    if actual != spec.expected:
        raise AppImageError(
            f"literal mismatch for {spec.identifier} at {hex32(spec.address)}: "
            f"expected 0x{spec.expected:0{spec.width * 2}x}, "
            f"got 0x{actual:0{spec.width * 2}x}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "width_bytes": spec.width,
        "value": f"0x{actual:0{spec.width * 2}x}",
    }


def pldck_device_to_object(device_number: int) -> int | None:
    return {1: 6, 2: 5}.get(device_number)


def pld_object_backend_index(device_number: int) -> int | None:
    return {6: 0, 5: 1, 1: 2}.get(device_number)


def data_volume_slot_name(slot: int) -> str | None:
    return DATA_VOLUME_SLOT_NAMES.get(slot)


def drive_info_recognition_status_name(status: int) -> str | None:
    return DRIVE_INFO_RECOGNITION_STATUS_NAMES.get(status)


def drive_info_change_mask_statuses(mask: int) -> list[tuple[int, str]]:
    known_mask = sum(DRIVE_INFO_RECOGNITION_STATUS_NAMES)
    if mask < 0 or mask > 0xFF or mask & ~known_mask:
        raise AppImageError(f"unsupported DriveInfo change mask: 0x{mask:x}")
    return [
        (value, name)
        for value, name in DRIVE_INFO_RECOGNITION_STATUS_NAMES.items()
        if mask & value
    ]


def stock_usb_media_eligible(recognition_status: int, media_type: int) -> bool:
    return (recognition_status & USB_CANONICAL_READY_STATUS) != 0 and (
        media_type in USB_ACCEPTED_MEDIA_TYPES
    )


def verify_u32_table(
    data: bytes,
    mapping: AddressMap,
    spec: U32TableSpec,
) -> dict[str, Any]:
    size_bytes = len(spec.values) * 4
    offset = mapping.address_to_offset(spec.address, size_bytes)
    actual = tuple(read_u32(data, offset + index * 4) for index in range(len(spec.values)))
    if actual != spec.values:
        raise AppImageError(
            f"table mismatch for {spec.identifier} at {hex32(spec.address)}: "
            f"expected {spec.values}, got {actual}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "values": [hex32(value) for value in actual],
    }


def dvd_mechanism_handler_occurrences(
    matrix: bytes,
    handler_pool_index: int,
) -> list[tuple[int, int]]:
    expected_size = (
        DVD_MECHANISM_TRANSITION_STATE_COUNT * DVD_MECHANISM_EVENT_COUNT
    )
    if len(matrix) != expected_size:
        raise AppImageError(
            "DVD mechanism transition matrix must be exactly "
            f"{expected_size} bytes"
        )
    if not 0 <= handler_pool_index <= 0xFF:
        raise AppImageError(
            f"invalid DVD mechanism handler-pool index: {handler_pool_index}"
        )
    return [
        (state, event_index)
        for state in range(DVD_MECHANISM_TRANSITION_STATE_COUNT)
        for event_index in range(DVD_MECHANISM_EVENT_COUNT)
        if matrix[state * DVD_MECHANISM_EVENT_COUNT + event_index]
        == handler_pool_index
    ]


def verify_pld_state_table(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    state_table = verify_u32_table(data, mapping, PLD_STATE_NAME_TABLE)
    component_handlers = verify_u32_table(data, mapping, PLD_COMPONENT_HANDLER_TABLE)
    records = []
    for state in PLD_STATES:
        expected = state.name.encode("ascii") + b"\x00"
        name_offset = mapping.address_to_offset(state.name_address, len(expected))
        if data[name_offset : name_offset + len(expected)] != expected:
            raise AppImageError(f"PLD state name mismatch for state {state.state_id}")
        handler = None
        if state.component_id is not None:
            handler = PLD_COMPONENT_HANDLER_TABLE.values[state.component_id]
        records.append(
            {
                "state_id": state.state_id,
                "id": state.identifier,
                "component_id": state.component_id,
                "role": state.role,
                "name": state.name,
                "name_address": hex32(state.name_address),
                "name_file_offset": hex_offset(name_offset),
                "component_handler_address": None if handler is None else hex32(handler),
            }
        )
    return {
        "states": records,
        "state_name_table": state_table,
        "component_handler_table": component_handlers,
    }


def verify_pld_mode_sequences(
    data: bytes,
    mapping: AddressMap,
    directory: U32TableSpec,
    mode_sequences: tuple[PldModeSequenceSpec, ...],
) -> dict[str, Any]:
    if tuple(mode.mode for mode in mode_sequences) != tuple(range(6)):
        raise AppImageError(f"noncanonical PLD mode set for {directory.identifier}")
    directory_report = verify_u32_table(data, mapping, directory)
    sequence_reports = []
    seen_addresses = set()
    modes = []
    for mode in mode_sequences:
        state_ids = pld_mode_sequence_state_ids(mode_sequences, mode.mode)
        sequence = mode.sequence
        event_tables = () if sequence is None else sequence.values[1::2]
        if any(not 0 <= state_id < len(PLD_STATES) for state_id in state_ids):
            raise AppImageError(f"invalid state in PLD mode {mode.mode}")
        if sequence is not None and sequence.address not in seen_addresses:
            sequence_reports.append(verify_u32_table(data, mapping, sequence))
            seen_addresses.add(sequence.address)
        modes.append(
            {
                "mode": mode.mode,
                "sequence_table": None if sequence is None else sequence.identifier,
                "sequence_address": None if sequence is None else hex32(sequence.address),
                "sequence_size_bytes": 0 if sequence is None else len(sequence.values) * 4,
                "state_ids": list(state_ids),
                "states": [PLD_STATES[state_id].identifier for state_id in state_ids],
                "event_table_addresses": [hex32(address) for address in event_tables],
            }
        )
    return {
        "directory": directory_report,
        "modes": modes,
        "sequence_tables": sequence_reports,
    }


def verify_u32_word_occurrences(
    data: bytes,
    mapping: AddressMap,
    identifier: str,
    value: int,
    expected_addresses: tuple[int, ...],
) -> dict[str, Any]:
    needle = struct.pack("<I", value)
    offsets = []
    cursor = 0
    while True:
        offset = data.find(needle, cursor)
        if offset < 0:
            break
        offsets.append(offset)
        cursor = offset + 1
    actual_addresses = tuple(mapping.base_address + offset for offset in offsets)
    if actual_addresses != expected_addresses:
        raise AppImageError(
            f"word occurrence mismatch for {identifier}: "
            f"expected {expected_addresses}, got {actual_addresses}"
        )
    return {
        "id": identifier,
        "value": hex32(value),
        "addresses": [hex32(address) for address in actual_addresses],
        "file_offsets": [
            hex_offset(address - mapping.base_address)
            for address in actual_addresses
        ],
    }


def sys_load_event_index(message_type: int, subtype: int) -> int | None:
    if message_type == 0x007D:
        return {
            0: 6,
            1: 7,
            2: 2,
            3: 3,
            4: 10,
            5: 12,
            6: 13,
            7: 14,
            8: 15,
        }.get(subtype)
    if message_type == 0x07D0:
        return 1 if subtype == 1 else None
    if message_type == 0x00A0:
        return 16 if subtype == 0x14 else None
    return {
        0x00A3: 4,
        0x00A4: 5,
        0x00A5: 11,
        0x00CD: 8,
        0x008E: 9,
    }.get(message_type)


def sys_ctrl_event_index(
    message_type: int,
    subtype: int = 0,
    payload_signature: int | None = None,
) -> int | None:
    if message_type == 0x7595:
        return 1
    if message_type == 0x0091:
        return 2
    if message_type == 0x00A0:
        return {0x0D: 3, 0x0A: 5}.get(subtype)
    if message_type == 0x00A1:
        return 4 if payload_signature == 0x00010000 else None
    if message_type == 0x0064:
        return 6
    if message_type == 0x008D:
        return 7
    return None


def system_ctrl_power_handler_address(low_state: int, event_index: int) -> int | None:
    tables = {
        2: SYSTEM_CTRL_POWER_LOW2_HANDLERS.values,
        3: SYSTEM_CTRL_POWER_LOW3_HANDLERS.values,
        4: SYSTEM_CTRL_POWER_LOW4_HANDLERS.values,
    }
    handlers = tables.get(low_state)
    if handlers is None or not 0 <= event_index < len(handlers):
        return None
    return handlers[event_index]


def system_power_reboot_path(
    *,
    caller_allowed: bool,
    group1_pending: bool,
    group2_pending: bool,
    stage3_request_sent: bool,
    terminal_event: str | None,
) -> dict[str, Any]:
    if terminal_event not in (None, "ack", "timeout"):
        raise AppImageError(f"unsupported SYS power terminal event: {terminal_event}")
    if not caller_allowed:
        return {
            "result": "rejected",
            "stored_low_state": None,
            "finalizer_reached": False,
        }
    if group1_pending or group2_pending:
        return {
            "result": "precondition_pending",
            "stored_low_state": 4,
            "finalizer_reached": False,
        }
    if not stage3_request_sent:
        return {
            "result": "direct_finalizer",
            "stored_low_state": 4,
            "finalizer_reached": True,
        }
    if terminal_event is None:
        return {
            "result": "wait_for_stage3_terminal_event",
            "stored_low_state": 4,
            "finalizer_reached": False,
        }
    return {
        "result": f"{terminal_event}_to_low2_entry_finalizer",
        "stored_low_state": 2,
        "finalizer_reached": True,
    }


def sh4_physical_address(address: int) -> int:
    if not 0 <= address <= MASK32:
        raise AppImageError("SH-4 address must fit in 32 bits")
    return address & SH4_PHYSICAL_MASK


def sys_load_normal_media_action(media_event_code: int, validator_result: int) -> str:
    if media_event_code == 2 and validator_result == 1:
        return "select_dvd_and_enter_file_reading"
    return "stay"


def sys_load_recovery_class(
    loading_journal_open: bool,
    dvd_mechanism_directory_open: bool,
    boot_image_open: bool,
    ecu_directory_open: bool,
) -> int:
    if loading_journal_open:
        return 1 if dvd_mechanism_directory_open else 2
    if boot_image_open or ecu_directory_open:
        return 3
    return 0


def sys_load_safe_backup_next_state(source_object: int, load_mode: int) -> int:
    if source_object == 7 or not 0 <= load_mode <= 13:
        return 19
    if load_mode in (0, 1):
        return 20
    if load_mode in (3, 6, 7, 8, 9, 10):
        return 11
    return 19


def sys_load_zzattrib_stored_value(
    file_reading_state: int,
    payload_first_u16: int,
) -> int:
    if not 0 <= payload_first_u16 <= 0xFFFF:
        raise AppImageError("ZZATTRIB first field must fit in 16 bits")
    if file_reading_state == 3:
        return payload_first_u16
    if file_reading_state == 20:
        return ZZATTRIB_SAFE_MARKER
    raise AppImageError("ZZATTRIB callback is not bound to this SYS_Load state")


def zzattrib_candidate_order_action(first_word: int, record_count: int) -> str:
    if not 0 <= first_word <= 0xFFFF:
        raise AppImageError("ZZATTRIB first field must fit in 16 bits")
    if record_count < 0:
        raise AppImageError("APP candidate record count must not be negative")
    if record_count == 0:
        return "no_candidates"
    if first_word in ZZATTRIB_SORT_VALUES:
        return "sort_ver_text_descending"
    return "preserve_directory_scan_order"


def pld_load_mode_for_sys_load_mode(sys_load_mode: int) -> int:
    if sys_load_mode in (0, 1):
        return 0
    return {
        2: 1,
        3: 3,
        4: 4,
        11: 5,
    }.get(sys_load_mode, 6)


def pld_component_result_action(load_mode: int, result_code: int) -> str:
    if not 0 <= load_mode <= 6:
        raise AppImageError(f"unsupported PLD load mode: {load_mode}")
    if not 0 <= result_code <= MASK32:
        raise AppImageError(f"unsupported PLD component result: {result_code}")
    if result_code == 0:
        return "ok"
    if result_code == 8 and load_mode != 5:
        return "skip"
    return "error"


def pld_app_dsp_xtp_missing_result(component_id: int) -> int:
    if component_id not in (6, 7, 8):
        raise AppImageError(f"unsupported staged component id: {component_id}")
    return pld_component_missing_result(component_id)


def pld_component_missing_policy(component_id: int) -> PldMissingSourcePolicySpec:
    for policy in PLD_MISSING_SOURCE_POLICIES:
        if policy.component_id == component_id:
            return policy
    raise AppImageError(f"unclassified PLD component id: {component_id}")


def pld_component_missing_result(component_id: int) -> int:
    return pld_component_missing_policy(component_id).missing_result_code


def pld_component_selected_modes(component_id: int) -> tuple[int, ...]:
    if not any(state.component_id == component_id for state in PLD_STATES):
        raise AppImageError(f"unknown PLD component id: {component_id}")
    selected = []
    for mode in range(len(PLD_MAIN_MODE_SEQUENCES)):
        state_ids = pld_expanded_state_ids(mode)
        if any(PLD_STATES[state_id].component_id == component_id for state_id in state_ids):
            selected.append(mode)
    return tuple(selected)


def pld_component_missing_action(component_id: int, load_mode: int) -> str:
    selected_modes = pld_component_selected_modes(component_id)
    if load_mode not in selected_modes:
        raise AppImageError(
            f"PLD component {component_id} is not selected in load mode {load_mode}"
        )
    return pld_component_result_action(
        load_mode,
        pld_component_missing_result(component_id),
    )


def pld_mode_sequence_state_ids(
    mode_sequences: tuple[PldModeSequenceSpec, ...],
    mode: int,
) -> tuple[int, ...]:
    if not 0 <= mode < len(mode_sequences) or mode_sequences[mode].mode != mode:
        raise AppImageError(f"unsupported PLD sequence mode: {mode}")
    sequence = mode_sequences[mode].sequence
    if sequence is None:
        return ()
    if len(sequence.values) % 2 != 0:
        raise AppImageError(f"odd PLD sequence table: {sequence.identifier}")
    return sequence.values[::2]


def pld_expanded_state_ids(mode: int) -> tuple[int, ...]:
    expanded = []
    for state_id in pld_mode_sequence_state_ids(PLD_MAIN_MODE_SEQUENCES, mode):
        if state_id == 4:
            expanded.extend(pld_mode_sequence_state_ids(PLD_FLASH_MODE_SEQUENCES, mode))
        elif state_id == 9:
            expanded.extend(pld_mode_sequence_state_ids(PLD_NAVI_MODE_SEQUENCES, mode))
        else:
            expanded.append(state_id)
    return tuple(expanded)


def sys_load_loading_result_action(load_mode: int) -> str:
    if 11 <= load_mode <= 13:
        return "notify_requester_and_enter_normal"
    return "enter_loading_complete"


def sys_load_loading_result_eject_action(
    load_mode: int,
    attribute_value: int,
    source_object: int,
) -> str:
    if 11 <= load_mode <= 13:
        return "no_eject"
    if attribute_value == ZZATTRIB_SAFE_MARKER and source_object == 6:
        return "request_disc_eject"
    return "no_eject"


def sys_load_completion_media_action(source_object: int, media_status: int) -> str:
    if source_object != 6:
        return "stay"
    if media_status == 0x10:
        return "request_system_reboot"
    if media_status == 0x20:
        return "request_disc_eject"
    return "stay"


def sys_load_loading_complete_action(
    load_mode: int,
    selected_component_index: int,
    event_index: int,
) -> str:
    if event_index not in (7, 16):
        return "not_handled"
    if 2 <= load_mode <= 4:
        if selected_component_index == 0:
            return "request_system_reboot"
        return "stay"
    if 6 <= load_mode <= 10:
        return "enter_upload_complete_wait"
    return "stay"


def sys_load_upload_complete_action(event_index: int) -> str:
    if event_index == 13:
        return "request_system_reboot"
    return "not_handled"


def verify_sys_load_state_names(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    records = []
    for index, (expected_pointer, expected_name) in enumerate(SYS_LOAD_STATE_NAMES):
        pointer_address = SYS_LOAD_STATE_NAME_TABLE_ADDRESS + index * 8
        pointer_offset = mapping.address_to_offset(pointer_address, 4)
        actual_pointer = read_u32(data, pointer_offset)
        if actual_pointer != expected_pointer:
            raise AppImageError(
                f"state-name pointer mismatch for index {index}: "
                f"expected {hex32(expected_pointer)}, got {hex32(actual_pointer)}"
            )
        expected = expected_name.encode("ascii") + b"\x00"
        name_offset = mapping.address_to_offset(actual_pointer, len(expected))
        if data[name_offset : name_offset + len(expected)] != expected:
            raise AppImageError(f"state-name text mismatch for index {index}")
        record = {
            "state_index": index,
            "name": expected_name,
            "pointer_address": hex32(pointer_address),
            "pointer": hex32(actual_pointer),
            "file_offset": hex_offset(name_offset),
        }
        if index + 1 < len(SYS_LOAD_STATE_NAMES):
            successor = read_u32(data, pointer_offset + 4)
            if successor != index + 1:
                raise AppImageError(
                    f"state-name successor mismatch for index {index}: {successor}"
                )
            record["successor_state_index"] = successor
        records.append(record)
    return {
        "address": hex32(SYS_LOAD_STATE_NAME_TABLE_ADDRESS),
        "states": records,
        "layout": (
            "Each state-name pointer except the final one is followed by the next "
            "one-based state index."
        ),
    }


def decode_boot_mode(raw_word: int) -> dict[str, int]:
    if not 0 <= raw_word <= 0xFFFF:
        raise AppImageError("boot-mode register value must fit in 16 bits")
    masked = (~raw_word) & 0x38
    mode, code = BOOT_MODE_MAP[masked]
    return {
        "raw_word": raw_word,
        "masked_value": masked,
        "mode": mode,
        "code": code,
    }


def verify_device_transition(
    data: bytes,
    mapping: AddressMap,
    spec: DeviceTransitionSpec,
) -> dict[str, Any]:
    call_offset = mapping.address_to_offset(spec.call_address, 2)
    if read_u16(data, call_offset) != 0x410B:
        raise AppImageError(
            f"expected JSR @r1 at {hex32(spec.call_address)} for {spec.identifier}"
        )

    literal_offset = mapping.address_to_offset(spec.target_literal_address, 4)
    actual_target = read_u32(data, literal_offset)
    if actual_target != spec.target_address:
        raise AppImageError(
            f"transition target mismatch for {spec.identifier}: "
            f"expected {hex32(spec.target_address)}, got {hex32(actual_target)}"
        )

    expected_selector = 0xE400 | spec.selected_device
    selector_records = []
    for address in spec.selector_addresses:
        offset = mapping.address_to_offset(address, 2)
        actual = read_u16(data, offset)
        if actual != expected_selector:
            raise AppImageError(
                f"device selector mismatch for {spec.identifier} at {hex32(address)}: "
                f"expected 0x{expected_selector:04x}, got 0x{actual:04x}"
            )
        selector_records.append(
            {
                "address": hex32(address),
                "file_offset": hex_offset(offset),
                "instruction_word": f"0x{actual:04x}",
            }
        )

    return {
        "id": spec.identifier,
        "call_address": hex32(spec.call_address),
        "call_file_offset": hex_offset(call_offset),
        "target_literal_address": hex32(spec.target_literal_address),
        "target_address": hex32(spec.target_address),
        "selected_device": spec.selected_device,
        "selector_instructions": selector_records,
    }


def verify_string(data: bytes, mapping: AddressMap, spec: StringSpec) -> dict[str, Any]:
    expected = spec.text.encode("ascii") + b"\x00"
    actual = data[spec.offset : spec.offset + len(expected)]
    if actual != expected:
        raise AppImageError(
            f"string mismatch for {spec.identifier} at {hex_offset(spec.offset)}"
        )
    return {
        "id": spec.identifier,
        "category": spec.category,
        "text": spec.text,
        "address": hex32(mapping.offset_to_address(spec.offset, len(expected))),
        "file_offset": hex_offset(spec.offset),
    }


def verify_task(data: bytes, mapping: AddressMap, spec: TaskSpec) -> dict[str, Any]:
    expected = (spec.name_address, spec.control_address, spec.entry_address)
    actual = tuple(read_u32(data, spec.record_offset + index * 4) for index in range(3))
    if actual != expected:
        raise AppImageError(
            f"task record mismatch for {spec.name} at {hex_offset(spec.record_offset)}"
        )
    name_offset = mapping.address_to_offset(spec.name_address, len(spec.name) + 1)
    if data[name_offset : name_offset + len(spec.name) + 1] != spec.name.encode("ascii") + b"\x00":
        raise AppImageError(f"task name mismatch for {spec.name}")
    mapping.address_to_offset(spec.entry_address, 2)
    return {
        "name": spec.name,
        "record_offset": hex_offset(spec.record_offset),
        "name_address": hex32(spec.name_address),
        "control_address": hex32(spec.control_address),
        "entry_address": hex32(spec.entry_address),
        "entry_file_offset": hex_offset(mapping.address_to_offset(spec.entry_address, 2)),
    }


def language_versions_compatible(app_version: bytes, lang_version: bytes) -> bool:
    if len(app_version) != VERSION_SIZE or len(lang_version) != VERSION_SIZE:
        raise AppImageError("APP and LANG versions must both contain exactly 8 bytes")
    return all(app == ord("*") or app == lang for app, lang in zip(app_version, lang_version))


def compare_app_version_text(candidate: bytes, installed: bytes) -> int:
    if (
        len(candidate) > APP_RELEASE_TEXT_CAPACITY
        or len(installed) > APP_RELEASE_TEXT_CAPACITY
    ):
        raise AppImageError(
            f"APP version text must fit within {APP_RELEASE_TEXT_CAPACITY} bytes"
        )
    left = candidate.ljust(APP_RELEASE_TEXT_CAPACITY, b"\x00")
    right = installed.ljust(APP_RELEASE_TEXT_CAPACITY, b"\x00")
    for candidate_byte, installed_byte in zip(left, right):
        if candidate_byte == 0 and installed_byte == 0:
            return 0
        if candidate_byte == APP_RELEASE_WILDCARD or installed_byte == APP_RELEASE_WILDCARD:
            continue
        if candidate_byte < installed_byte:
            return -1
        if candidate_byte > installed_byte:
            return 1
    return 0


def app_release_decision(candidate: bytes, installed: bytes) -> int:
    comparison = compare_app_version_text(candidate, installed)
    if comparison > 0:
        return APP_RELEASE_CANDIDATE_NEWER
    if comparison < 0:
        return APP_RELEASE_INSTALLED_NEWER
    return APP_RELEASE_EQUAL


def sort_app_version_texts_newest_first(values: list[bytes]) -> list[bytes]:
    return sorted(
        values,
        key=cmp_to_key(lambda left, right: compare_app_version_text(right, left)),
    )


def boot_loading_mode(installed_family: bytes, candidate_family: bytes) -> int:
    if (
        len(installed_family) != BOOT_FAMILY_SIZE
        or len(candidate_family) != BOOT_FAMILY_SIZE
    ):
        raise AppImageError(
            "installed and candidate BOT families must both contain exactly 3 bytes"
        )
    return (
        NORMAL_LOADING_MODE
        if installed_family == candidate_family
        else MAGIC_LOADING_MODE
    )


def loading_journal_status_offset(component_id: int) -> int:
    for field in LOADING_JOURNAL_STATUS_FIELDS:
        if component_id in field.component_ids:
            return field.offset
    raise AppImageError(f"unsupported loading-journal component id: {component_id}")


def simulate_staged_file_transitions() -> list[dict[str, Any]]:
    files = {"active": "installed", "backup": "installed"}

    def snapshot(completed_steps: int, last_step: str | None) -> dict[str, Any]:
        return {
            "completed_steps": completed_steps,
            "last_step": last_step,
            "files": {
                role: files[role]
                for role in ("active", "backup", "temporary")
                if role in files
            },
            "active_present": "active" in files,
            "installed_version_present": "installed" in files.values(),
            "candidate_version_present": "candidate" in files.values(),
        }

    states = [snapshot(0, None)]
    for completed_steps, spec in enumerate(STAGED_OPERATIONS, start=1):
        if spec.operation == "remove":
            if spec.source is None:
                raise AppImageError(f"remove operation {spec.identifier} has no source")
            files.pop(spec.source, None)
        elif spec.operation == "copy":
            if spec.destination is None or spec.source is None:
                raise AppImageError(f"copy operation {spec.identifier} is incomplete")
            if spec.source == "candidate":
                value = "candidate"
            else:
                try:
                    value = files[spec.source]
                except KeyError as error:
                    raise AppImageError(
                        f"copy source {spec.source} is absent at {spec.identifier}"
                    ) from error
            files[spec.destination] = value
        elif spec.operation == "rename":
            if spec.destination is None or spec.source is None:
                raise AppImageError(f"rename operation {spec.identifier} is incomplete")
            try:
                value = files.pop(spec.source)
            except KeyError as error:
                raise AppImageError(
                    f"rename source {spec.source} is absent at {spec.identifier}"
                ) from error
            files[spec.destination] = value
        else:
            raise AppImageError(
                f"unsupported staged operation {spec.operation} at {spec.identifier}"
            )
        states.append(snapshot(completed_steps, spec.identifier))
    return states


def end_around_word_sum(data: bytes) -> int:
    if len(data) % 4 != 0:
        raise AppImageError("word-sum input length must be divisible by four")
    total = 0
    for (word,) in struct.iter_unpack("<I", data):
        next_total = (total + word) & MASK32
        carry = int(next_total < total)
        total = (next_total + carry) & MASK32
    return total


def trailing_checksum_observation(data: bytes) -> dict[str, Any]:
    if len(data) < 8 or len(data) % 4 != 0:
        raise AppImageError("checksum observation requires at least two 32-bit words")
    prefix_sum = end_around_word_sum(data[:-4])
    stored = read_u32(data, len(data) - 4)
    validation_value = (prefix_sum + stored) & MASK32
    return {
        "size_bytes": len(data),
        "stored_trailing_word": hex32(stored),
        "prefix_end_around_sum": hex32(prefix_sum),
        "validation_value": hex32(validation_value),
        "valid_as_complete_descriptor_region": validation_value == 0,
    }


def family_logical_path(family: str, segments: tuple[str, ...]) -> str:
    if len(family) != 3 or not family.isascii() or not family.isalnum():
        raise AppImageError(f"invalid PLD family: {family!r}")
    return "/" + "/".join((family, *segments))


def pld_logical_path(selector: int, family: str) -> str:
    try:
        spec = next(item for item in PLD_PATH_SELECTORS if item.selector == selector)
    except StopIteration as error:
        raise AppImageError(f"unknown PLD path selector: 0x{selector:02x}") from error
    return family_logical_path(family, spec.segments)


def pld_big_endian_end_around_sum(data: bytes) -> int:
    if len(data) % 4 != 0:
        raise AppImageError("PLD word-sum input length must be divisible by four")
    total = 0
    for (word,) in struct.iter_unpack(">I", data):
        next_total = (total + word) & MASK32
        carry = int(next_total < total)
        total = (next_total + carry) & MASK32
    return total


def pld_trailing_checksum_observation(data: bytes) -> dict[str, Any]:
    if len(data) < 8 or len(data) % 4 != 0:
        raise AppImageError(
            "PLD checksum observation requires at least two 32-bit words"
        )
    prefix_sum = pld_big_endian_end_around_sum(
        data[:-PLD_CONTAINER_TRAILING_CHECKSUM_BYTES]
    )
    stored = struct.unpack_from(">I", data, len(data) - 4)[0]
    validation_value = (prefix_sum + stored) & MASK32
    return {
        "size_bytes": len(data),
        "stored_trailing_word": hex32(stored),
        "prefix_end_around_sum": hex32(prefix_sum),
        "validation_value": hex32(validation_value),
        "valid": validation_value == 0,
    }


def pld_container_observation(data: bytes) -> dict[str, Any]:
    minimum_size = (
        PLD_CONTAINER_SEGMENT_TABLE_OFFSET
        + PLD_CONTAINER_SEGMENT_RECORD_BYTES
        + PLD_CONTAINER_TRAILING_CHECKSUM_BYTES
    )
    if len(data) < minimum_size:
        raise AppImageError(
            f"PLD container is shorter than minimum {minimum_size} bytes"
        )
    if len(data) % 4 != 0:
        raise AppImageError("PLD container length must be divisible by four")
    segment_count = read_u32(data, PLD_CONTAINER_SEGMENT_COUNT_OFFSET)
    if not PLD_CONTAINER_MINIMUM_SEGMENTS <= segment_count <= PLD_CONTAINER_MAXIMUM_SEGMENTS:
        raise AppImageError(
            f"PLD segment count outside 1..128: {segment_count}"
        )
    table_end = (
        PLD_CONTAINER_SEGMENT_TABLE_OFFSET
        + segment_count * PLD_CONTAINER_SEGMENT_RECORD_BYTES
    )
    payload_end = len(data) - PLD_CONTAINER_TRAILING_CHECKSUM_BYTES
    if table_end > payload_end:
        raise AppImageError("PLD segment table extends into the trailing checksum")

    segments = []
    for index in range(segment_count):
        record_offset = (
            PLD_CONTAINER_SEGMENT_TABLE_OFFSET
            + index * PLD_CONTAINER_SEGMENT_RECORD_BYTES
        )
        source_offset = read_u32(
            data,
            record_offset + PLD_CONTAINER_SEGMENT_OFFSET_FIELD,
        )
        size_bytes = read_u32(
            data,
            record_offset + PLD_CONTAINER_SEGMENT_SIZE_FIELD,
        )
        end_offset = source_offset + size_bytes
        metadata = data[record_offset + 8 : record_offset + 0x20]
        segments.append(
            {
                "index": index,
                "record_file_offset": hex_offset(record_offset),
                "source_offset": hex_offset(source_offset),
                "size_bytes": size_bytes,
                "end_offset": hex_offset(end_offset),
                "within_file_before_checksum": end_offset <= payload_end,
                "metadata_hex": metadata.hex(),
            }
        )

    version_raw = data[:8]
    version_text = version_raw.split(b"\x00", 1)[0]
    try:
        version = version_text.decode("ascii")
    except UnicodeDecodeError:
        version = None
    return {
        "version_field": {
            "file_offset": hex_offset(0),
            "size_bytes": 8,
            "raw_hex": version_raw.hex(),
            "ascii_before_nul": version,
        },
        "segment_count": segment_count,
        "segment_count_file_offset": hex_offset(
            PLD_CONTAINER_SEGMENT_COUNT_OFFSET
        ),
        "segment_table_file_offset": hex_offset(
            PLD_CONTAINER_SEGMENT_TABLE_OFFSET
        ),
        "segment_record_size_bytes": PLD_CONTAINER_SEGMENT_RECORD_BYTES,
        "segments": segments,
        "all_segments_within_file_before_checksum": all(
            segment["within_file_before_checksum"] for segment in segments
        ),
        "declared_payload_size_bytes": sum(
            segment["size_bytes"] for segment in segments
        ),
        "checksum": pld_trailing_checksum_observation(data),
    }


def verify_pld_peripheral_contract(
    data: bytes,
    mapping: AddressMap,
    strings_by_category: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    selectors = []
    seen_selectors: set[int] = set()
    for spec in PLD_PATH_SELECTORS:
        if spec.selector in seen_selectors:
            raise AppImageError(f"duplicate PLD path selector: 0x{spec.selector:02x}")
        seen_selectors.add(spec.selector)
        selectors.append(
            {
                "selector": f"0x{spec.selector:02x}",
                "id": spec.identifier,
                "case_address": hex32(spec.case_address),
                "case_file_offset": hex_offset(
                    mapping.address_to_offset(spec.case_address, 2)
                ),
                "logical_path": pld_logical_path(spec.selector, "X2J"),
                "path_template": "/{candidate_bot_family}"
                + "".join(f"/{segment}" for segment in spec.segments),
                "family_relative_segments": list(spec.segments),
            }
        )
    if seen_selectors != set(range(0x11, 0x1E)):
        raise AppImageError("PLD path selector coverage must be exactly 0x11..0x1d")

    expected_path_strings = {
        "%s/%s",
        "%s/%s/%s",
        "%s/%s/%s/%s",
        "ECU_UP",
        "AUDIO",
        "PROG",
        "EQU",
        "HDRADIO",
        "XMRADIO",
        "DISP",
        "DTV",
        "DATA",
        "SUB_CPU",
        "DVD_MEC",
        "BTFW",
    }
    observed_path_strings = {
        record["text"] for record in strings_by_category["pld_path"]
    }
    if observed_path_strings != expected_path_strings:
        raise AppImageError("PLD path-builder string set mismatch")

    region_ids = {spec.identifier for spec in REGIONS}
    required_region_ids = {
        "staging_path_builder",
        "pld_source_file_enumerator",
        "pld_peripheral_descriptor_file_lookup",
        "pld_peripheral_descriptor_iterator",
        "pld_checksum_accumulator",
        "pld_checksum_validator",
        "pld_display_unit_id_gate",
    }
    components = []
    for spec in PLD_PERIPHERAL_COMPONENTS:
        required_region_ids.update(
            {spec.constructor_region_id, spec.validator_region_id}
        )
        if spec.version_gate_region_id is not None:
            required_region_ids.add(spec.version_gate_region_id)
        components.append(
            {
                "component_id": spec.component_id,
                "id": spec.identifier,
                "path_selector": f"0x{spec.path_selector:02x}",
                "logical_path": pld_logical_path(spec.path_selector, "X2J"),
                "constructor_region_id": spec.constructor_region_id,
                "container_validator_region_id": spec.validator_region_id,
                "selector_byte": f"0x{spec.selector_byte:02x}",
                "protocol_selector": (
                    None
                    if spec.protocol_selector is None
                    else f"0x{spec.protocol_selector:02x}"
                ),
                "preconditions": list(spec.preconditions),
                "version_policy": spec.version_policy,
                "version_gate_region_id": spec.version_gate_region_id,
            }
        )
    missing_regions = sorted(required_region_ids - region_ids)
    if missing_regions:
        raise AppImageError(
            f"PLD peripheral contract lacks regions: {', '.join(missing_regions)}"
        )
    if [spec.component_id for spec in PLD_PERIPHERAL_COMPONENTS] != list(
        range(10, 18)
    ):
        raise AppImageError("PLD peripheral component coverage must be exactly 10..17")

    checksum_fixture = bytes.fromhex("00000001ffffffff")
    fixture_observation = pld_trailing_checksum_observation(checksum_fixture)
    if not fixture_observation["valid"]:
        raise AppImageError("PLD checksum fixture does not satisfy the recovered algorithm")

    return {
        "logical_path_builder": {
            "region_id": "staging_path_builder",
            "family_source_address": hex32(0x0A683AD0),
            "family_source_role": (
                "three-byte candidate BOT family populated before normal or "
                "cross-family mode selection"
            ),
            "selectors": selectors,
            "verified_strings": strings_by_category["pld_path"],
        },
        "source_enumeration": {
            "enumerator_region_id": "pld_source_file_enumerator",
            "descriptor_lookup_region_id": "pld_peripheral_descriptor_file_lookup",
            "descriptor_iterator_region_id": "pld_peripheral_descriptor_iterator",
            "manual_backend_selector": 4,
            "manual_enumeration_buffer_bytes": PLD_ENUMERATION_BUFFER_BYTES,
            "manual_composite_length_rule": (
                "directory byte length + entry byte length + 4 must be <= 304"
            ),
            "ignored_directory_entries": [".", ".."],
            "descriptor_path_capacity_bytes": PLD_LOGICAL_PATH_CAPACITY_BYTES,
            "iterator_maximum_index": 0x7FFFFFFE,
            "termination": "stop after a successful lookup clears the continuation flag",
            "other_backend": "delegate to the storage abstraction with operation class 7",
        },
        "components": components,
        "container": {
            "captured_identity_prefix_bytes": 8,
            "segment_count_file_offset": hex_offset(
                PLD_CONTAINER_SEGMENT_COUNT_OFFSET
            ),
            "segment_count_range": [
                PLD_CONTAINER_MINIMUM_SEGMENTS,
                PLD_CONTAINER_MAXIMUM_SEGMENTS,
            ],
            "segment_table_file_offset": hex_offset(
                PLD_CONTAINER_SEGMENT_TABLE_OFFSET
            ),
            "segment_record_size_bytes": PLD_CONTAINER_SEGMENT_RECORD_BYTES,
            "segment_offset_field": hex_offset(
                PLD_CONTAINER_SEGMENT_OFFSET_FIELD
            ),
            "segment_size_field": hex_offset(PLD_CONTAINER_SEGMENT_SIZE_FIELD),
            "declared_payload_size": "sum of all segment size fields",
            "checksum": {
                "accumulator_region_id": "pld_checksum_accumulator",
                "validator_region_id": "pld_checksum_validator",
                "word_byte_order": "big-endian",
                "word_size_bytes": 4,
                "carry_rule": "add end-around carry after each 32-bit word",
                "stored_word_location": "final 4 bytes",
                "acceptance_rule": "(prefix_sum + stored_big_endian_word) mod 2^32 == 0",
                "fixture": fixture_observation,
            },
        },
        "verified_region_ids": sorted(required_region_ids),
        "boundary": (
            "The logical paths, enumeration rules, common container layout, checksum, unit "
            "preconditions, and pre-upload version policies are exact for the owned X2J APP. "
            "The APP evidence does not prove that an arbitrary file with this shape is safe for "
            "a target peripheral, nor does it replace component-specific protocol validation."
        ),
    }


def verify_dedicated_peripheral_update_contract(
    data: bytes,
    mapping: AddressMap,
    strings_by_category: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    required_region_ids = {
        "system_load_end_ecu",
        "system_load_ecu_registration_wrapper",
        "system_load_ecu_registration",
        "peripheral_source_path_router",
        "pld_background_record_lookup",
        "pld_background_message_builder",
        "pld_background_ecu_initializer",
        "pld_background_ecu_start",
        "dvd_mechanism_dispatcher",
        "dvd_mechanism_state_setter",
        "dvd_package_start_handler",
        "dvd_package_message_selector",
        "dvd_package_start_dispatch",
        "dvd_mechanism_status_mapper",
        "dvd_mechanism_transition_matrix",
        "dvd_completion_arming_handler",
        "dvd_update_start_handler",
        "dvd_update_write_handler",
        "dvd_update_retry_handler",
        "dvd_update_source_opener",
        "dvd_update_writer",
        "btfw_sub_reader",
        "btfw_motor_reader",
        "btfw_update_practice",
        "btfw_update_orchestrator",
        "btfw_start_handler",
        "btfw_event_dispatcher",
        "mgr_bt_initialization",
        "btfw_system_message_broker",
        "mgr_bt_internal_message_builder",
    }
    region_ids = {spec.identifier for spec in REGIONS}
    missing_regions = sorted(required_region_ids - region_ids)
    if missing_regions:
        raise AppImageError(
            "dedicated peripheral update contract lacks regions: "
            + ", ".join(missing_regions)
        )

    literals = [
        verify_literal(data, mapping, spec)
        for spec in DEDICATED_PERIPHERAL_UPDATE_LITERALS
    ]
    expected_string_ids = [
        "dvd_update_source_opener_name",
        "dvd_update_writer_name",
        "btfw_start_request_name",
        "btfw_debug_start_request_name",
        "btfw_standard_start_request_name",
        "btfw_orchestrator_result_name",
        "btfw_completion_result_name",
    ]
    owner_strings = strings_by_category["dedicated_peripheral_update"]
    if [record["id"] for record in owner_strings] != expected_string_ids:
        raise AppImageError("dedicated peripheral update string set mismatch")

    background_record_tables = [
        verify_u32_table(data, mapping, spec)
        for spec in (
            PLD_BACKGROUND_ECU_DEFAULT_RECORDS,
            PLD_BACKGROUND_ECU_ALTERNATE_RECORDS,
        )
    ]

    dvd_matrix_base = DVD_MECHANISM_TRANSITION_MATRIX_ADDRESS
    dvd_matrix_stride = DVD_MECHANISM_EVENT_COUNT
    dvd_matrix_size = (
        DVD_MECHANISM_TRANSITION_STATE_COUNT * DVD_MECHANISM_EVENT_COUNT
    )
    dvd_matrix_offset = mapping.address_to_offset(dvd_matrix_base, dvd_matrix_size)
    dvd_matrix = data[dvd_matrix_offset : dvd_matrix_offset + dvd_matrix_size]
    exact_handler_occurrences = {
        0x0B: [(1, 14), (35, 14)],
        0x2D: [(32, 3)],
    }
    for handler_pool_index, expected in exact_handler_occurrences.items():
        actual = dvd_mechanism_handler_occurrences(
            dvd_matrix,
            handler_pool_index,
        )
        if actual != expected:
            raise AppImageError(
                "unexpected DVD mechanism transition occurrences for handler "
                f"0x{handler_pool_index:02x}: expected {expected}, got {actual}"
            )
    dvd_transitions = (
        (1, 12, 0x0A, 0x08482800, "package_start"),
        (32, 3, 0x2D, 0x084854D0, "source_open"),
        (34, 13, 0x2E, 0x084855D8, "write"),
        (35, 14, 0x0B, 0x08482870, "completion_arm"),
        (35, 19, 0x30, 0x084857C0, "retry_or_fail"),
    )
    for state, event_index, _, _, _ in dvd_transitions:
        expected_address = dvd_matrix_base + state * dvd_matrix_stride + event_index
        matching = [
            spec
            for spec in DEDICATED_PERIPHERAL_UPDATE_LITERALS
            if spec.address == expected_address and spec.width == 1
        ]
        if len(matching) != 1:
            raise AppImageError(
                f"DVD transition state {state} event {event_index} is not exact"
            )

    btfw_table_base = 0x09EF61F4
    btfw_event_count = 28
    btfw_start_event = 22
    for status in (0, 1):
        expected_address = btfw_table_base + (
            status * btfw_event_count + btfw_start_event
        ) * 4
        matching = [
            spec
            for spec in DEDICATED_PERIPHERAL_UPDATE_LITERALS
            if spec.address == expected_address
            and spec.width == 4
            and spec.expected == 0x091DA92C
        ]
        if len(matching) != 1:
            raise AppImageError(
                f"BTFW status {status} event {btfw_start_event} entry is not exact"
            )

    return {
        "pld_schedule_relation": {
            "pld_peripheral_component_ids": [
                spec.component_id for spec in PLD_PERIPHERAL_COMPONENTS
            ],
            "pld_peripheral_component_range": [10, 17],
            "dvd_mechanism_is_pld_peripheral_component": False,
            "bluetooth_firmware_is_pld_peripheral_component": False,
            "shared_path_builder_only": True,
            "meaning": (
                "DVD_MEC and BTFW reuse the family-bound path builder but are executed by "
                "dedicated IOM and MGR_BT state machines outside the eight PLD peripheral "
                "component descriptors."
            ),
        },
        "source_path_router": {
            "region_id": "peripheral_source_path_router",
            "address": hex32(0x082D11D4),
            "path_builder_address": hex32(0x082DCD78),
            "output_capacity_bytes": 0x100,
            "request_selectors": [
                {
                    "request_selector": 9,
                    "path_selector": "0x1c",
                    "logical_path": pld_logical_path(0x1C, "X2J"),
                    "reviewed_caller": hex32(0x0848B74C),
                    "owner": "IOM mechanism update",
                },
                {
                    "request_selector": 10,
                    "path_selector": "0x1d",
                    "logical_path": pld_logical_path(0x1D, "X2J"),
                    "reviewed_callers": [hex32(0x0911040C), hex32(0x09111A94)],
                    "owner": "MGR_BT firmware update",
                },
            ],
        },
        "background_package_trigger": {
            "initializer_region_id": "pld_background_ecu_initializer",
            "producer_region_id": "pld_background_ecu_start",
            "record_lookup_region_id": "pld_background_record_lookup",
            "message_builder_region_id": "pld_background_message_builder",
            "record_count": 2,
            "record_stride_bytes": 0x110,
            "record_tables": background_record_tables,
            "records": [
                {
                    "index": 0,
                    "initial_destination_control": hex32(0),
                    "path_selector": "0x1c",
                    "logical_path": pld_logical_path(0x1C, "X2J"),
                    "completion_component_selector": 0,
                    "owner": "IOM mechanism state machine",
                },
                {
                    "index": 1,
                    "initial_destination_control": hex32(0),
                    "path_selector": "0x1d",
                    "logical_path": pld_logical_path(0x1D, "X2J"),
                    "completion_component_selector": 1,
                    "owner": "MGR_BT state machine",
                },
            ],
            "runtime_control_registration": {
                "wrapper_region_id": "system_load_ecu_registration_wrapper",
                "wrapper_address": hex32(0x082D105C),
                "record_writer_region_id": "system_load_ecu_registration",
                "record_writer_address": hex32(0x082DDA28),
                "accepted_record_indexes": [0, 1],
                "bluetooth_firmware": {
                    "initialization_region_id": "mgr_bt_initialization",
                    "initialization_address": hex32(0x091D6DC4),
                    "control_storage_address": hex32(0x0CBFEB44),
                    "record_index": 1,
                },
                "dvd_mechanism": {
                    "record_index": 0,
                    "exact_registration_caller_identified": False,
                },
            },
            "standard_message": {
                "message_type": "0x006d",
                "payload_words_at_offsets_0c_through_18": [0, 0, 0, 0],
                "mode_field_offset": "0x1c",
                "mode_field_value": 0,
                "send_api_address": hex32(0x08209D74),
            },
            "boundary": (
                "The exact runtime registration call for record 0 is not identified. The "
                "record role, standard message construction, IOM receiver, and downstream "
                "DVD state transitions are exact. Record 1 registration is directly bound "
                "to MGR_BT initialization."
            ),
        },
        "completion_bridge": {
            "region_id": "system_load_end_ecu",
            "address": hex32(0x082D1078),
            "message_type": "0x00dc",
            "destination_control_address": hex32(0x0CBFED14),
            "destination_task": "PLD_Exe",
            "component_selector_field": "second argument, copied without conversion",
            "result_field": {
                "first_argument_zero": 0,
                "first_argument_nonzero": -1,
            },
            "component_selectors": {
                "dvd_mechanism": 0,
                "bluetooth_firmware": 1,
            },
        },
        "dvd_mechanism": {
            "owner": "IOM mechanism state machine",
            "pld_peripheral_component": False,
            "dispatcher": {
                "region_id": "dvd_mechanism_dispatcher",
                "address": hex32(0x084817FC),
                "state_storage_address": hex32(0x0D3AA550),
                "state_setter_region_id": "dvd_mechanism_state_setter",
                "state_setter_address": hex32(0x08481BBC),
                "state_count": DVD_MECHANISM_TRANSITION_STATE_COUNT,
                "event_count": dvd_matrix_stride,
                "transition_matrix_address": hex32(dvd_matrix_base),
                "transition_matrix_region_id": "dvd_mechanism_transition_matrix",
                "handler_pool_address": hex32(0x09F7F2E0),
                "exact_handler_pool_index_occurrences": {
                    f"0x{handler_pool_index:02x}": [
                        {"state": state, "event_index": event_index}
                        for state, event_index in occurrences
                    ]
                    for handler_pool_index, occurrences
                    in exact_handler_occurrences.items()
                },
                "transitions": [
                    {
                        "state": state,
                        "event_index": event_index,
                        "handler_pool_index": handler_pool_index,
                        "handler_address": hex32(handler_address),
                        "role": role,
                    }
                    for state, event_index, handler_pool_index, handler_address, role
                    in dvd_transitions
                ],
            },
            "package_trigger": {
                "background_record_index": 0,
                "message_type": "0x006d",
                "message_mode_value": 0,
                "selector_region_id": "dvd_package_message_selector",
                "dispatch_region_id": "dvd_package_start_dispatch",
                "raw_event": "0x100c",
                "event_index": 12,
                "required_state": 1,
                "handler_pool_index": 0x0A,
                "handler_region_id": "dvd_package_start_handler",
                "handler_address": hex32(0x08482800),
                "actions": {
                    "sets_update_active_flag_address": hex32(0x0D3AA440),
                    "preparation_call_address": hex32(0x084754D8),
                    "next_state": 32,
                },
            },
            "source_open_trigger": {
                "mapper_region_id": "dvd_mechanism_status_mapper",
                "incoming_message_type": "0x04d3",
                "mechanism_status": "0x0000d002",
                "raw_event": "0x1003",
                "event_index": 3,
                "required_state": 32,
                "handler_pool_index": 0x2D,
            },
            "start": {
                "handler_region_id": "dvd_update_start_handler",
                "handler_address": hex32(0x084854D0),
                "gate": (
                    "message word at offset 0x10 equals zero and global byte "
                    "0x0d3aa448 equals zero"
                ),
                "source_opener_region_id": "dvd_update_source_opener",
                "source_opener_address": hex32(0x0848B74C),
                "source_path_request_selector": 9,
                "logical_path": pld_logical_path(0x1C, "X2J"),
            },
            "write": {
                "handler_region_id": "dvd_update_write_handler",
                "handler_address": hex32(0x084855D8),
                "transfer_initializer_address": hex32(0x0848BDF4),
                "transfer_descriptor_size_bytes": 12,
                "writer_region_id": "dvd_update_writer",
                "writer_address": hex32(0x0848BAFC),
                "writer_condition": "transfer length at descriptor offset 8 is positive",
                "successful_dispatch_next_state": 35,
            },
            "completion": {
                "pending_flag_address": hex32(0x0D3AA43C),
                "arming_handler_region_id": "dvd_completion_arming_handler",
                "arming_handler_address": hex32(0x08482870),
                "arming_handler_pool_index": 0x0B,
                "normal_trigger": {
                    "incoming_message_type": "0x04d3",
                    "mechanism_status": "0x0000d008",
                    "raw_event": "0x100e",
                    "event_index": 14,
                    "required_state": 35,
                    "handler_pool_index": 0x0B,
                },
                "shared_handler_occurrences": [
                    {"state": state, "event_index": event_index}
                    for state, event_index in exact_handler_occurrences[0x0B]
                ],
                "success_handoff": {
                    "reviewed_call_site": hex32(0x08487324),
                    "first_argument": 0,
                    "component_selector": 0,
                    "clears_pending_flag": True,
                },
                "retry_exhaustion": {
                    "handler_region_id": "dvd_update_retry_handler",
                    "handler_address": hex32(0x084857C0),
                    "maximum_retry_count": 3,
                    "first_argument": 1,
                    "component_selector": 0,
                },
                "interpretation": (
                    "The completion arming handler is shared with ordinary state 1 event 14. "
                    "The update-specific normal branch is exact because the write handler "
                    "sets state 35 and D008 maps to event 14 in that state."
                ),
            },
        },
        "bluetooth_firmware": {
            "owner": "MGR_BT state machine",
            "pld_peripheral_component": False,
            "runtime_control_registration": {
                "initialization_region_id": "mgr_bt_initialization",
                "initialization_address": hex32(0x091D6DC4),
                "control_storage_address": hex32(0x0CBFEB44),
                "registration_wrapper_address": hex32(0x082D105C),
                "background_record_index": 1,
            },
            "package_trigger": {
                "background_record_index": 1,
                "message_type": "0x006d",
                "message_mode_value": 0,
                "broker_region_id": "btfw_system_message_broker",
                "broker_address": hex32(0x091DDB54),
                "branch_predicate_address": hex32(0x091D6CE8),
                "predicate_nonzero_branch": {
                    "internal_message_builder_region_id": (
                        "mgr_bt_internal_message_builder"
                    ),
                    "internal_message_builder_address": hex32(0x091DDCD4),
                    "internal_message_type": "0x04c7",
                    "internal_event_index": 22,
                    "preserves_original_mode_field": True,
                    "dispatch_class": "0x0000",
                    "dispatcher_address": hex32(0x091DABC0),
                },
                "predicate_zero_branch": {
                    "debug_mode_minus_one_reports_completion": False,
                    "standard_mode_result": 0,
                    "standard_mode_component_selector": 1,
                    "completion_bridge_address": hex32(0x082D1078),
                },
            },
            "dispatcher": {
                "region_id": "btfw_event_dispatcher",
                "address": hex32(0x091DABC0),
                "event_source": "low 12 bits of the word at message offset 0x0a",
                "event_count": btfw_event_count,
                "status_count": 7,
                "handler_table_address": hex32(btfw_table_base),
                "start_event_index": btfw_start_event,
                "start_statuses": [0, 1],
                "start_handler_address": hex32(0x091DA92C),
            },
            "start": {
                "handler_region_id": "btfw_start_handler",
                "handler_address": hex32(0x091DA92C),
                "mode_source": "signed 32-bit field at message offset 0x1c",
                "debug_mode": {
                    "message_value": -1,
                    "orchestrator_argument": -1,
                    "reports_to_system_load": False,
                },
                "standard_mode": {
                    "other_message_values": True,
                    "orchestrator_argument": 1,
                    "orchestrator_minus_one_result": -1,
                    "other_orchestrator_result": 0,
                    "component_selector": 1,
                    "reports_to_system_load": True,
                },
            },
            "orchestrator": {
                "region_id": "btfw_update_orchestrator",
                "address": hex32(0x09112EE0),
                "practice_region_id": "btfw_update_practice",
                "practice_address": hex32(0x091129C8),
                "sequence": [
                    "initialize negotiation",
                    "send sub firmware",
                    "change baud rate",
                    "send block information and size",
                    "send motor firmware",
                    "verify checksum",
                    "restore serial settings and send reset",
                ],
                "source_readers": [
                    {
                        "role": "sub firmware",
                        "region_id": "btfw_sub_reader",
                        "address": hex32(0x0911040C),
                    },
                    {
                        "role": "motor firmware",
                        "region_id": "btfw_motor_reader",
                        "address": hex32(0x09111A94),
                    },
                ],
                "source_contract": {
                    "debug_mode_path": "/ECU_UP/BTFW",
                    "standard_mode_path_request_selector": 10,
                    "standard_mode_logical_path": pld_logical_path(0x1D, "X2J"),
                    "record_count_file_offset": "0x00000040",
                    "required_record_count": 2,
                    "record_name_probe_offsets": ["0x00000060", "0x000000b0"],
                    "record_base_offsets": ["0x00000050", "0x000000a0"],
                },
            },
            "completion": {
                "bridge_address": hex32(0x082D1078),
                "component_selector": 1,
                "orchestrator_return_minus_one": -1,
                "other_orchestrator_return": 0,
                "standard_mode_only": True,
            },
            "boundary": (
                "The package producer, record-1 registration, message broker, event-22 "
                "conversion, dispatch, loader, and completion behavior are exact. The "
                "hardware meaning and live result of the branch predicate remain "
                "unresolved."
            ),
        },
        "verified_tables": background_record_tables,
        "verified_literals": literals,
        "verified_strings": owner_strings,
        "verified_region_ids": sorted(required_region_ids),
        "boundary": (
            "The dedicated loaders and their SYS_Load completion messages are exact for the "
            "owned X2J APP. No update was executed, and target peripheral compatibility is not "
            "established by static control flow."
        ),
    }


def verify_file_identity(
    path: Path,
    manifest_path: Path,
    logical_path: str,
) -> tuple[bytes, dict[str, Any]]:
    record = load_manifest_record(manifest_path, logical_path)
    try:
        data = path.read_bytes()
    except OSError as error:
        raise AppImageError(f"cannot read {logical_path} from {path}: {error}") from error
    if len(data) != record["size_bytes"]:
        raise AppImageError(
            f"size mismatch for {logical_path}: expected {record['size_bytes']}, got {len(data)}"
        )
    actual_sha256 = hashlib.sha256(data).hexdigest()
    if actual_sha256 != record["sha256"]:
        raise AppImageError(
            f"sha256 mismatch for {logical_path}: expected {record['sha256']}, got {actual_sha256}"
        )
    return data, {
        "path": logical_path,
        "size_bytes": len(data),
        "sha256": actual_sha256,
    }


def verify_language_stage_pointer(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    actual = read_u32(data, LANGUAGE_STAGE_POINTER_OFFSET)
    if actual != LANGUAGE_STAGE_HANDLER_ADDRESS:
        raise AppImageError(
            "language stage dispatch pointer mismatch at "
            + hex_offset(LANGUAGE_STAGE_POINTER_OFFSET)
        )
    actual_address = mapping.offset_to_address(LANGUAGE_STAGE_POINTER_OFFSET, 4)
    if actual_address != LANGUAGE_STAGE_POINTER_ADDRESS:
        raise AppImageError("language stage dispatch slot address mismatch")
    return {
        "slot_address": hex32(actual_address),
        "file_offset": hex_offset(LANGUAGE_STAGE_POINTER_OFFSET),
        "handler_address": hex32(actual),
        "handler_file_offset": hex_offset(mapping.address_to_offset(actual, 2)),
    }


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
            "mapped_address": hex32(mapping.offset_to_address(APP_RELEASE_FILE_OFFSET, 1)),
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
                {"selector": 4, "id": "data_version", "offset": "0x0e0", "characters": 32},
                {"selector": 5, "id": "parts", "offset": "0x120", "characters": 32},
                {"selector": 6, "id": "disc_mode", "offset": "0x160", "bits": "13..15"},
                {"selector": 7, "id": "address_type", "offset": "0x160", "bits": "10..12"},
                {"selector": 8, "id": "disc_version", "offset": "0x162", "characters": 16},
                {"selector": 9, "id": "raw_volume_data_address", "offset": "0x180", "bytes": 10},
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


def verify_pld_flash_source_to_destination_bridge(
    data: bytes,
    mapping: AddressMap,
    verified_strings: list[dict[str, Any]],
) -> dict[str, Any]:
    literals = [
        verify_literal(data, mapping, spec) for spec in FLASH_SOURCE_BRIDGE_LITERALS
    ]
    event_tables = [
        verify_u32_table(data, mapping, component.event_table)
        for component in PLD_FLASH_SOURCE_BRIDGE_COMPONENTS
    ]
    state_tables = [
        verify_u32_table(data, mapping, component.state_table)
        for component in PLD_FLASH_SOURCE_BRIDGE_COMPONENTS
    ]
    if any(
        component.event_table.values[0] != 0x082DE528
        for component in PLD_FLASH_SOURCE_BRIDGE_COMPONENTS
    ):
        raise AppImageError("SKIN, BOT, and SPLASH do not share the component entry")
    if PLD_SKIN_EVENT_TABLE.values != PLD_BOOT_EVENT_TABLE.values:
        raise AppImageError("SKIN and BOT event tables are not identical")
    if PLD_SPLASH_EVENT_TABLE.values[2] != 0x082DEAA8:
        raise AppImageError("SPLASH event table does not retain its special third handler")

    string_ids = {record["id"] for record in verified_strings}
    expected_string_ids = {
        "boot_directory",
        "boot_active",
        "splash_directory",
        "splash_type_prefix",
        "splash_type_format",
    }
    if string_ids != expected_string_ids:
        raise AppImageError(
            f"flash bridge string set mismatch: {sorted(string_ids)}"
        )

    components = []
    for component, event_table, state_table in zip(
        PLD_FLASH_SOURCE_BRIDGE_COMPONENTS,
        event_tables,
        state_tables,
        strict=True,
    ):
        try:
            state = PLD_STATES[component.state_id]
        except IndexError as error:
            raise AppImageError(
                f"missing PLD state {component.state_id} for {component.identifier}"
            ) from error
        expected_state_identifier = {
            "BOT": "boot",
        }.get(component.identifier, component.identifier.lower())
        if (
            state.identifier != expected_state_identifier
            or state.component_id != component.component_id
        ):
            raise AppImageError(
                f"PLD flash bridge mismatch for {component.identifier}: "
                f"state {component.state_id}, component {component.component_id}"
            )

        if component.source_family_domain == "outer_wrapper":
            source_directory = (
                PLD_OUTER_PACKAGE_ROOT + "/" + "/".join(component.source_segments)
            )
            source = {
                "family_domain": component.source_family_domain,
                "source_object": "source descriptor + 0x00",
                "directory": source_directory,
                "kind": component.source_kind,
                "resolved_path_expression": (
                    source_directory
                    if component.source_kind == "directory_tree"
                    else f"{source_directory}/<first ordinary file>"
                ),
            }
        elif component.source_family_domain == "installed_family":
            if component.source_storage_selector != 1:
                raise AppImageError("SPLASH source must use storage selector 1")
            source_directory = "/{installed_bot_family}/" + "/".join(
                component.source_segments
            )
            source = {
                "family_domain": component.source_family_domain,
                "source_object": component.source_storage_selector,
                "path_selector": "0x20",
                "directory": source_directory,
                "kind": component.source_kind,
                "directory_number_getter_address": hex32(0x082C83EC),
                "resolved_path_expression": (
                    f"{source_directory}/<first ordinary file>"
                ),
            }
        else:
            raise AppImageError(
                f"unsupported flash source domain: {component.source_family_domain}"
            )

        if component.identifier == "SKIN":
            destination = {
                "storage_selector": 1,
                "temporary_selector": "0x57",
                "temporary_path": "/{candidate_bot_family}/SKIN_TMP",
                "active_selector": "0x1e",
                "active_path": "/{candidate_bot_family}/SKIN",
                "x2e_temporary_path": "/X2E/SKIN_TMP",
                "x2e_active_path": "/X2E/SKIN",
            }
            operations = [
                {
                    "id": "remove_existing_tree",
                    "region_ids": [
                        "pld_skin_destination_cleanup",
                        "staging_replace_path_wrapper",
                        "staging_recursive_remove",
                    ],
                },
                {
                    "id": "copy_source_tree_to_temporary",
                    "region_ids": [
                        "pld_skin_copy_and_promote",
                        "staging_directory_copy_wrapper",
                        "staging_recursive_directory_copy",
                    ],
                },
                {
                    "id": "promote_temporary_tree",
                    "region_ids": [
                        "pld_skin_copy_and_promote",
                        "staging_replace_path_wrapper",
                    ],
                },
            ]
        elif component.identifier == "BOT":
            destination = {
                "storage_selector": 1,
                "directory_selector": "0x0f",
                "directory_path": "/{candidate_bot_family}/BOT",
                "active_selector": "0x09",
                "active_path": "/{candidate_bot_family}/BOT/BOT.BIN",
                "x2e_active_path": "/X2E/BOT/BOT.BIN",
            }
            operations = [
                {
                    "id": "copy_source_to_candidate_boot",
                    "region_ids": ["pld_boot_source_probe"],
                },
                {
                    "id": "validate_candidate_boot_container",
                    "region_ids": ["pld_boot_container_checksum"],
                },
                {
                    "id": "enter_boot_flash_decision",
                    "region_ids": ["pld_boot_flash_decision"],
                },
            ]
        else:
            destination = {
                "read_buffer": "source descriptor + 0x08",
                "read_capacity": "source descriptor + 0x0c",
                "next_state_machine": PLD_SPLASH_STATE_TABLE.identifier,
            }
            operations = [
                {
                    "id": "read_installed_family_splash",
                    "region_ids": ["pld_splash_source_probe"],
                },
                {
                    "id": "enter_splash_flash_decision",
                    "region_ids": ["pld_splash_flash_decision"],
                },
            ]

        components.append(
            {
                "id": component.identifier,
                "state_id": component.state_id,
                "component_id": component.component_id,
                "entry_handler_address": hex32(component.event_table.values[0]),
                "event_table": event_table,
                "state_table": state_table,
                "source": source,
                "destination": destination,
                "operations": operations,
            }
        )

    return {
        "component_entry_region_id": "pld_standard_component_entry",
        "common_entry_handler_address": hex32(0x082DE528),
        "event_tables": event_tables,
        "state_tables": state_tables,
        "components": components,
        "cross_family_same_pass_observation": {
            "candidate_family_buffer": hex32(CANDIDATE_BOOT_FAMILY_BUFFER),
            "installed_family_buffer": hex32(INSTALLED_BOOT_FAMILY_BUFFER),
            "candidate_targets": [
                "/{candidate_bot_family}/SKIN",
                "/{candidate_bot_family}/BOT/BOT.BIN",
            ],
            "installed_source": (
                "/{installed_bot_family}/SKIN/SPLASH/TYPE<n>/"
                "<first ordinary file>"
            ),
            "candidate_and_installed_domains_are_distinct": True,
        },
        "verified_literals": literals,
        "verified_strings": verified_strings,
        "boundary": (
            "The exact current pass stages SKIN and BOT below the candidate BOT family, "
            "but selects SPLASH from the installed-family SKIN tree on storage selector 1. "
            "This does not establish a post-restart second pass or prove that candidate-family "
            "SPLASH resources are flashed during the cross-family pass."
        ),
    }


def verify_pld_source_to_destination_bridge(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    literals = [
        verify_literal(data, mapping, spec) for spec in SOURCE_BRIDGE_LITERALS
    ]
    event_tables = verify_u32_table(data, mapping, PLD_APP_DSP_XTP_EVENT_TABLES)
    handlers_per_component = 9
    common_handlers = PLD_APP_DSP_XTP_EVENT_TABLES.values[:handlers_per_component]
    for index in range(3):
        start = index * handlers_per_component
        end = start + handlers_per_component
        if PLD_APP_DSP_XTP_EVENT_TABLES.values[start:end] != common_handlers:
            raise AppImageError("APP, DSP, and XTP event tables are not identical")

    staged_by_id = {component.identifier: component for component in STAGED_COMPONENTS}
    components = []
    for index, bridge in enumerate(PLD_SOURCE_BRIDGE_COMPONENTS):
        try:
            staged = staged_by_id[bridge.identifier]
            state = PLD_STATES[bridge.state_id]
        except (KeyError, IndexError) as error:
            raise AppImageError(
                f"incomplete source bridge for {bridge.identifier}"
            ) from error
        if state.identifier != bridge.identifier.lower() or state.component_id != bridge.component_id:
            raise AppImageError(
                f"PLD state/component mismatch for {bridge.identifier}: "
                f"state {bridge.state_id}, component {bridge.component_id}"
            )
        if staged.component_id != bridge.component_id:
            raise AppImageError(
                f"staged component mismatch for {bridge.identifier}: "
                f"expected {bridge.component_id}, got {staged.component_id}"
            )

        if bridge.source_kind == "selected_candidate_record_path":
            source = {
                "kind": bridge.source_kind,
                "record_path_offset": hex_offset(DIRECTORY_PATH_OFFSET),
                "copied_verbatim_to_buffer": hex32(PLD_CANDIDATE_PATH_BUFFER),
                "resolved_path_expression": (
                    "selected_candidate_record.fpass"
                ),
                "x2j_wrapper_expression": "ZZPROG/X2J/APP/<selected APP file>",
            }
        elif bridge.source_kind == "first_ordinary_file":
            if bridge.source_directory is None:
                raise AppImageError(
                    f"source directory missing for {bridge.identifier}"
                )
            source_directory = f"{PLD_OUTER_PACKAGE_ROOT}/{bridge.source_directory}"
            source = {
                "kind": bridge.source_kind,
                "directory": source_directory,
                "resolver_region_id": "pld_source_file_path_resolver",
                "enumerator_region_id": "pld_source_file_enumerator",
                "ordinary_file_condition": "enumeration metadata word 0 equals zero",
                "resolved_path_expression": f"{source_directory}/<first ordinary file>",
            }
        else:
            raise AppImageError(
                f"unsupported source bridge kind for {bridge.identifier}: "
                f"{bridge.source_kind}"
            )

        destination_segments = (staged.directory, staged.temporary)
        components.append(
            {
                "id": bridge.identifier,
                "state_id": bridge.state_id,
                "component_id": bridge.component_id,
                "event_table_address": hex32(
                    PLD_APP_DSP_XTP_EVENT_TABLES.address
                    + index * handlers_per_component * 4
                ),
                "entry_handler_address": hex32(common_handlers[0]),
                "source": source,
                "destination": {
                    "storage_selector": 1,
                    "path_selector": f"0x{bridge.destination_selector:02x}",
                    "path_template": "/{candidate_bot_family}/"
                    + "/".join(destination_segments),
                    "x2e_example_path": family_logical_path(
                        "X2E",
                        destination_segments,
                    ),
                },
            }
        )

    return {
        "session_context": {
            "initializer_region_id": "loading_session_initializer",
            "operator_source_root": PLD_OUTER_PACKAGE_ROOT,
            "message_inputs": [
                {
                    "message_offset": "0x10",
                    "destination": "source descriptor + 0x00",
                    "value": "source object",
                },
                {
                    "message_offset": "0x14",
                    "destination": hex32(PLD_SOURCE_ROOT_BUFFER),
                    "value": "outer source root copied as a C string",
                },
                {
                    "message_offset": "0x18",
                    "destination": hex32(PLD_CANDIDATE_PATH_BUFFER),
                    "value": (
                        "candidate record path at record offset 0 copied as a C string"
                    ),
                },
            ],
            "work_buffer_allocation_bytes": PLD_WORK_BUFFER_SIZE,
        },
        "source_descriptor": {
            "address": hex32(PLD_SOURCE_DESCRIPTOR_ADDRESS),
            "size_bytes": 16,
            "fields": [
                {
                    "offset": "0x00",
                    "value": "source object from SYS_Load message + 0x10",
                },
                {
                    "offset": "0x04",
                    "value": "resolved component source-path pointer",
                },
                {
                    "offset": "0x08",
                    "value": "allocated work-buffer pointer",
                },
                {
                    "offset": "0x0c",
                    "value": "work-buffer size",
                },
            ],
            "source_path_buffer": hex32(PLD_SOURCE_PATH_BUFFER),
        },
        "component_dispatch": {
            "component_entry_region_id": "pld_standard_component_entry",
            "component_id_mapper_region_id": "pld_component_id_mapper",
            "execute_request_sender_region_id": "pld_execute_request_sender",
            "message_type": f"0x{PLD_COMPONENT_EXECUTE_MESSAGE:04x}",
            "destination_task": "PLD_Exe",
            "event_tables": event_tables,
            "handlers_per_component": handlers_per_component,
            "common_entry_handler_address": hex32(common_handlers[0]),
        },
        "components": components,
        "candidate_copy": {
            "handler_region_id": "staged_copy_candidate_to_temporary",
            "copy_wrapper_region_id": "staging_copy_file_wrapper",
            "source_arguments": [
                "source descriptor + 0x00: source object",
                "source descriptor + 0x04: resolved source path",
            ],
            "destination_storage_selector": 1,
            "destination_path_source": (
                "candidate BOT family plus component-specific temporary selector"
            ),
            "work_buffer_arguments": [
                "source descriptor + 0x08: work-buffer pointer",
                "source descriptor + 0x0c: work-buffer size",
            ],
            "post_copy_checksum": True,
        },
        "cross_family_x2e_example": {
            "outer_package_root": PLD_OUTER_PACKAGE_ROOT,
            "candidate_bot_family": "X2E",
            "destination_paths": [
                component["destination"]["x2e_example_path"]
                for component in components
            ],
        },
        "verified_literals": literals,
        "boundary": (
            "The stock source and destination domains are independent: the ordinary operator "
            "route remains under /ZZPROG/X2J, while APP, DSP, and XTP temporary files are "
            "built under the candidate BOT family. This proves the native cross-family "
            "transfer mechanism, not compatibility of a foreign APP, configuration, language "
            "set, BOT, or peripheral payload with the owned unit."
        ),
    }


def verify_staged_update_contract(
    data: bytes,
    mapping: AddressMap,
    strings_by_category: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    literals = [verify_literal(data, mapping, spec) for spec in STAGING_LITERALS]
    journal_literals = [
        verify_literal(data, mapping, spec) for spec in LOADING_JOURNAL_LITERALS
    ]
    handler_table = verify_u32_table(data, mapping, STAGED_HANDLER_TABLE)
    interruption_states = simulate_staged_file_transitions()
    final_files = interruption_states[-1]["files"]
    if final_files != {"active": "candidate", "backup": "candidate"}:
        raise AppImageError(f"unexpected staged-update final state: {final_files}")

    steps = []
    for index, (operation, handler) in enumerate(
        zip(STAGED_OPERATIONS, STAGED_HANDLER_TABLE.values, strict=True)
    ):
        steps.append(
            {
                "index": index,
                "id": operation.identifier,
                "handler_address": hex32(handler),
                "operation": operation.operation,
                "source": operation.source,
                "destination": operation.destination,
                "checksum_after_copy": operation.checksum_after_copy,
                "error_propagated_to_dispatcher": operation.error_propagated,
            }
        )

    status_fields = []
    for field in LOADING_JOURNAL_STATUS_FIELDS:
        status_fields.append(
            {
                "id": field.identifier,
                "component_ids": list(field.component_ids),
                "offset": hex_offset(field.offset),
                "width_bytes": 4,
            }
        )

    return {
        "flash_source_to_destination_bridge": (
            verify_pld_flash_source_to_destination_bridge(
                data,
                mapping,
                strings_by_category["flash_bridge"],
            )
        ),
        "source_to_destination_bridge": verify_pld_source_to_destination_bridge(
            data,
            mapping,
        ),
        "components": [
            {
                "id": component.identifier,
                "component_id": component.component_id,
                "directory": component.directory,
                "active": component.active,
                "backup": component.backup,
                "temporary": component.temporary,
            }
            for component in STAGED_COMPONENTS
        ],
        "dispatcher": {
            "address": hex32(0x082DFF04),
            "start_index_getter": hex32(0x082DFF6C),
            "start_index": 0,
            "handler_table": handler_table,
            "stop_condition": "first nonzero handler result",
        },
        "file_sequence": {
            "steps": steps,
            "directory_precondition": (
                "Step 0 creates the selected component directory before removing backup."
            ),
            "candidate_validation": (
                "Step 1 performs the only post-copy checksum validation and removes the "
                "temporary file when validation fails."
            ),
            "error_handling": (
                "Only step 1 returns a file-copy or checksum failure to the dispatcher. "
                "The reviewed remove, rename, and final backup-copy handlers return zero "
                "without propagating their underlying file-operation result."
            ),
            "normal_completion": final_files,
        },
        "journal": {
            "path": LOADING_JOURNAL_PATH,
            "size_bytes": LOADING_JOURNAL_SIZE,
            "creation": {
                "handler_address": hex32(0x082DB2E0),
                "open_mode": 4,
                "initial_action": "open and close the absolute journal path",
            },
            "removal_handler_address": hex32(0x082DB310),
            "family_fields": [
                {
                    "id": "installed_family",
                    "offset": hex_offset(0x00),
                    "slot_size_bytes": LOADING_JOURNAL_FAMILY_SLOT_SIZE,
                    "copied_bytes": BOOT_FAMILY_SIZE,
                },
                {
                    "id": "candidate_family",
                    "offset": hex_offset(0x04),
                    "slot_size_bytes": LOADING_JOURNAL_FAMILY_SLOT_SIZE,
                    "copied_bytes": BOOT_FAMILY_SIZE,
                },
            ],
            "status_fields": status_fields,
            "status_values": {
                "INIT": LOADING_STATUS_INIT,
                "LOAD": LOADING_STATUS_LOAD,
                "OK": LOADING_STATUS_OK,
                "ERROR": LOADING_STATUS_ERROR,
                "SKIP": LOADING_STATUS_SKIP,
            },
            "status_writer_address": hex32(0x082DB470),
            "component_result_writer_address": hex32(0x082DE302),
            "substep_index_field": None,
            "write_granularity": (
                "component status; the eight APP/DSP/XTP file handlers do not write a "
                "per-rename checkpoint"
            ),
            "verified_literals": journal_literals,
        },
        "interruption_model": {
            "states": interruption_states,
            "completed_step_counts_without_active_file": [
                state["completed_steps"]
                for state in interruption_states
                if not state["active_present"]
            ],
            "previous_version_present_through_completed_steps": max(
                state["completed_steps"]
                for state in interruption_states
                if state["installed_version_present"]
            ),
            "final_previous_version_present": interruption_states[-1][
                "installed_version_present"
            ],
            "boundary": (
                "The model executes the exact successful file sequence only. After handler "
                "index 3, with four steps complete, there is no active filename: candidate is "
                "backup and the previous version is temporary. The APP code does not expose "
                "a per-step journal checkpoint. The separately reviewed European BOT selector "
                "resolves this state by selecting APP.TMP, but no target X2J BOT image is "
                "available to establish the same behavior on the owned unit."
            ),
        },
        "verified_literals": literals,
        "boundary": (
            "Normal completion leaves active and backup as copies of the candidate and removes "
            "the installed version. APP.BAK is therefore not a durable previous-release rollback "
            "after completion. European BOT evidence establishes deterministic interruption "
            "recovery, and the APP restart contract establishes completion-media restart and "
            "the final transfer to BOT offset 0x30. The missing X2J BOT remains a hardware-safety "
            "boundary."
        ),
    }


def verify_pld_component_sequence_contract(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    literals = [verify_literal(data, mapping, spec) for spec in PLD_SEQUENCE_LITERALS]
    state_table = verify_pld_state_table(data, mapping)
    classified_state_tables = [
        verify_u32_table(data, mapping, table) for table in PLD_CLASSIFIED_STATE_TABLES
    ]
    classified_table_by_id = {
        table["id"]: table for table in classified_state_tables
    }
    decoded_state_tables = []
    dispatch_result_names = {
        0: "continue",
        1: "wait_for_async_event",
        2: "component_success",
        3: "component_error",
    }
    for spec in PLD_CLASSIFIED_STATE_TABLES:
        if len(spec.values) % 3 != 0:
            raise AppImageError(f"PLD state table {spec.identifier} is not triplet-aligned")
        entries = []
        for substate in range(len(spec.values) // 3):
            handler, progress, dispatch_result = spec.values[
                substate * 3 : substate * 3 + 3
            ]
            if dispatch_result not in dispatch_result_names:
                raise AppImageError(
                    f"unknown PLD dispatch result {dispatch_result} in {spec.identifier}"
                )
            entries.append(
                {
                    "substate": substate,
                    "handler_address": None if handler == 0 else hex32(handler),
                    "progress_value": progress,
                    "dispatch_result": dispatch_result,
                    "dispatch_action": dispatch_result_names[dispatch_result],
                }
            )
        decoded_state_tables.append(
            {
                "id": spec.identifier,
                "address": hex32(spec.address),
                "entries": entries,
            }
        )
    app_state_table = classified_table_by_id[PLD_APP_DSP_XTP_STATE_TABLE.identifier]
    flash = verify_pld_mode_sequences(
        data,
        mapping,
        PLD_FLASH_MODE_DIRECTORY,
        PLD_FLASH_MODE_SEQUENCES,
    )
    navi = verify_pld_mode_sequences(
        data,
        mapping,
        PLD_NAVI_MODE_DIRECTORY,
        PLD_NAVI_MODE_SEQUENCES,
    )
    main = verify_pld_mode_sequences(
        data,
        mapping,
        PLD_MAIN_MODE_DIRECTORY,
        PLD_MAIN_MODE_SEQUENCES,
    )

    expected_expanded = {
        0: (3, 5, 6, 7, *range(10, 24), 24, 25),
        1: tuple(range(13, 23)),
        2: (3, *range(10, 24), 5, 6, 7, 24, 25),
        3: (6, 7, *range(13, 23)),
        4: (13, 22),
        5: (8,),
    }
    expanded_modes = []
    for mode, expected in expected_expanded.items():
        actual = pld_expanded_state_ids(mode)
        if actual != expected:
            raise AppImageError(
                f"unexpected expanded PLD mode {mode}: expected {expected}, got {actual}"
            )
        components = [
            PLD_STATES[state_id].component_id
            for state_id in actual
            if PLD_STATES[state_id].component_id is not None
        ]
        expanded_modes.append(
            {
                "mode": mode,
                "state_ids": list(actual),
                "states": [PLD_STATES[state_id].identifier for state_id in actual],
                "component_ids": components,
            }
        )

    substate_names = (
        "source_probe",
        "candidate_validation",
        "staged_file_sequence",
        "completion",
        "terminal_success",
        "terminal_error",
        "state_6",
    )
    terminal_names = {0: "continue", 2: "success", 3: "error"}
    substates = []
    for index, identifier in enumerate(substate_names):
        handler, progress, terminal = PLD_APP_DSP_XTP_STATE_TABLE.values[
            index * 3 : index * 3 + 3
        ]
        substates.append(
            {
                "index": index,
                "id": identifier,
                "handler_address": None if handler == 0 else hex32(handler),
                "progress_percent": progress,
                "terminal_class": terminal,
                "terminal_action": terminal_names[terminal],
            }
        )

    missing_components = []
    for component_id, identifier in ((6, "APP"), (7, "DSP"), (8, "XTP")):
        result_code = pld_app_dsp_xtp_missing_result(component_id)
        actions = {
            str(mode): pld_component_result_action(mode, result_code)
            for mode in (0, 2)
        }
        missing_components.append(
            {
                "component_id": component_id,
                "id": identifier,
                "result_code": result_code,
                "selected_modes": [0, 2],
                "actions": actions,
                "journal_status": "ERROR" if result_code == 1 else "SKIP",
            }
        )

    region_by_id = {region.identifier: region for region in REGIONS}
    missing_source_policies = []
    for policy in PLD_MISSING_SOURCE_POLICIES:
        if policy.state_table.values[0] != policy.source_handler_address:
            raise AppImageError(
                f"PLD source handler mismatch in {policy.state_table.identifier}"
            )
        source_region = region_by_id.get(policy.source_region_id)
        if source_region is None or source_region.address != policy.source_handler_address:
            raise AppImageError(
                f"PLD source region mismatch for component {policy.identifier}"
            )
        for support_region_id in policy.support_region_ids:
            if support_region_id not in region_by_id:
                raise AppImageError(
                    f"missing PLD support region {support_region_id} for {policy.identifier}"
                )
        selected_modes = pld_component_selected_modes(policy.component_id)
        actions = {
            str(mode): pld_component_missing_action(policy.component_id, mode)
            for mode in selected_modes
        }
        missing_source_policies.append(
            {
                "component_id": policy.component_id,
                "id": policy.identifier,
                "state_table_id": policy.state_table.identifier,
                "source_region_id": policy.source_region_id,
                "support_region_ids": list(policy.support_region_ids),
                "source_handler_address": hex32(policy.source_handler_address),
                "missing_condition": policy.missing_condition,
                "missing_result_code": policy.missing_result_code,
                "missing_next_substate": policy.missing_next_substate,
                "selected_modes": list(selected_modes),
                "actions": actions,
                "requirements": {
                    mode: "required" if action == "error" else "optional"
                    for mode, action in actions.items()
                },
            }
        )

    additional_source_failure_outcomes = []
    for outcome in PLD_ADDITIONAL_SOURCE_FAILURE_OUTCOMES:
        policy = pld_component_missing_policy(outcome.component_id)
        if policy.source_handler_address != outcome.source_handler_address:
            raise AppImageError(
                f"PLD additional source outcome mismatch for {outcome.identifier}"
            )
        selected_modes = pld_component_selected_modes(outcome.component_id)
        additional_source_failure_outcomes.append(
            {
                "component_id": outcome.component_id,
                "id": outcome.identifier,
                "source_handler_address": hex32(outcome.source_handler_address),
                "condition": outcome.condition,
                "result_code": outcome.result_code,
                "next_substate": outcome.next_substate,
                "selected_modes": list(selected_modes),
                "actions": {
                    str(mode): pld_component_result_action(mode, outcome.result_code)
                    for mode in selected_modes
                },
            }
        )

    control_components = []
    for component in PLD_CONTROL_COMPONENTS:
        if component.state_table.values[0] != component.entry_handler_address:
            raise AppImageError(
                f"PLD control entry mismatch for component {component.identifier}"
            )
        entry_region = region_by_id.get(component.entry_region_id)
        if entry_region is None or entry_region.address != component.entry_handler_address:
            raise AppImageError(
                f"PLD control region mismatch for component {component.identifier}"
            )
        control_components.append(
            {
                "component_id": component.component_id,
                "id": component.identifier,
                "state_table_id": component.state_table.identifier,
                "entry_region_id": component.entry_region_id,
                "entry_handler_address": hex32(component.entry_handler_address),
                "role": component.role,
                "selected_modes": list(pld_component_selected_modes(component.component_id)),
                "package_source_probe": False,
            }
        )

    classified_requirements = []
    for mode in range(len(PLD_MAIN_MODE_SEQUENCES)):
        required = []
        optional = []
        for policy in PLD_MISSING_SOURCE_POLICIES:
            if mode not in pld_component_selected_modes(policy.component_id):
                continue
            action = pld_component_missing_action(policy.component_id, mode)
            (optional if action == "skip" else required).append(policy.identifier)
        classified_requirements.append(
            {
                "mode": mode,
                "required_when_scheduled": required,
                "optional_when_absent": optional,
            }
        )
    requirement_by_mode = {
        item["mode"]: item for item in classified_requirements
    }
    if requirement_by_mode[0]["required_when_scheduled"] != ["APP"]:
        raise AppImageError("unexpected classified requirements for PLD mode 0")
    if requirement_by_mode[2] != {
        **requirement_by_mode[0],
        "mode": 2,
    }:
        raise AppImageError("full PLD modes 0 and 2 have different requirements")
    if requirement_by_mode[5]["required_when_scheduled"] != ["SPLASH_ONLY"]:
        raise AppImageError("unexpected classified requirements for PLD mode 5")

    return {
        "state_model": state_table,
        "component_sequences": {
            "main": main,
            "flash": flash,
            "navi": navi,
            "expanded_modes": expanded_modes,
            "mode_sources": [
                {
                    "mode": 0,
                    "source": "SYS_Load modes 0 or 1, retained after a same-family check",
                },
                {"mode": 1, "source": "SYS_Load mode 2"},
                {
                    "mode": 2,
                    "source": "normal route changed by the cross-family loading check",
                },
                {"mode": 3, "source": "SYS_Load mode 3"},
                {"mode": 4, "source": "SYS_Load mode 4"},
                {"mode": 5, "source": "SYS_Load mode 11"},
            ],
            "normal_mode_0": {
                "main_states": ["before_proc", "flash", "navi", "after_proc", "language"],
                "flash_states": ["skin", "boot", "splash"],
                "navi_states": [
                    PLD_STATES[state_id].identifier for state_id in range(10, 24)
                ],
                "expanded_states": [
                    PLD_STATES[state_id].identifier
                    for state_id in expected_expanded[0]
                ],
            },
            "cross_family_mode_2": {
                "main_states": ["before_proc", "navi", "flash", "after_proc", "language"],
                "ordering_difference": "NAVI precedes FLASH",
            },
        },
        "app_dsp_xtp_substate_machine": {
            "shared_component_ids": [6, 7, 8],
            "table": app_state_table,
            "substates": substates,
            "missing_source_results": missing_components,
            "result_policy": {
                "0": "OK and continue",
                "8 in modes other than 5": "SKIP and continue",
                "all other results": "ERROR and terminate the nested sequence",
            },
            "package_requirement": {
                "APP": "required whenever the full NAVI sequence is selected",
                "DSP": "optional at the shared source-probe boundary",
                "XTP": "optional at the shared source-probe boundary",
            },
        },
        "classified_component_state_machines": {
            "tables": classified_state_tables,
            "decoded_tables": decoded_state_tables,
            "missing_source_policies": missing_source_policies,
            "additional_source_failure_outcomes": additional_source_failure_outcomes,
            "non_source_control_components": control_components,
            "requirements_by_mode": classified_requirements,
            "full_mode_0_and_2": {
                "required_when_scheduled": requirement_by_mode[0][
                    "required_when_scheduled"
                ],
                "optional_when_absent": requirement_by_mode[0][
                    "optional_when_absent"
                ],
            },
            "splash_only_mode_5": {
                "required_when_scheduled": requirement_by_mode[5][
                    "required_when_scheduled"
                ],
                "reason": "result 8 is an error in PLD mode 5",
            },
            "unclassified_component_ids": [],
            "boundary": (
                "The source probes establish absence behavior for every package-bearing PLD "
                "component. LOAD_MODE, BEFORE, ECU_AFTER, and AFTER are control state machines "
                "without package-source probes. The classifications do not prove compatibility, "
                "descriptor contents, or checksum coverage."
            ),
        },
        "verified_literals": literals,
        "boundary": (
            "The tables prove scheduled component order and absence policies for every "
            "package-bearing PLD component. ECU separately treats no-medium as result 1 and "
            "an ordinary source-file open failure as result 8. "
            "Mode 2 intentionally places the full NAVI sequence before FLASH, but that ordering "
            "does not establish compatibility of a foreign APP, BOT, configuration, or language set."
        ),
    }


def verify_operator_program_load_contract(
    data: bytes,
    mapping: AddressMap,
    recovery_strings: list[dict[str, Any]],
) -> dict[str, Any]:
    literals = [
        verify_literal(data, mapping, spec) for spec in SYS_LOAD_OPERATOR_LITERALS
    ]
    tables = [
        verify_u32_table(data, mapping, spec)
        for spec in (
            *SYS_LOAD_OPERATOR_TABLES,
            SYS_LOAD_LOADING_TABLE,
            *SYS_LOAD_SAFE_TABLES,
        )
    ]
    word_occurrences = [
        verify_u32_word_occurrences(data, mapping, identifier, value, addresses)
        for identifier, value, addresses in SYS_LOAD_OPERATOR_REFERENCE_WORDS
    ]

    if sys_load_event_index(0x07D0, 1) != 1:
        raise AppImageError("unexpected normal-media event index")
    if sys_load_event_index(0x007D, 0) != 6:
        raise AppImageError("unexpected ready-component event index")
    if sys_load_event_index(0x008E, 0) != 9:
        raise AppImageError("unexpected backup-complete event index")
    if sys_load_event_index(0x007D, 8) != 15:
        raise AppImageError("unexpected preprocess-ack event index")
    if pld_load_mode_for_sys_load_mode(1) != 0:
        raise AppImageError("unexpected PLD mode for the operator program-disc route")
    if sys_load_safe_backup_next_state(7, 0) != 19:
        raise AppImageError("unexpected SAFE backup state for an absent source")
    if sys_load_safe_backup_next_state(6, 0) != 20:
        raise AppImageError("unexpected SAFE backup state for recovery mode 0")
    if sys_load_safe_backup_next_state(6, 3) != 11:
        raise AppImageError("unexpected SAFE backup state for load mode 3")
    if sys_load_zzattrib_stored_value(3, 0x1234) != 0x1234:
        raise AppImageError("unexpected primary ZZATTRIB stored value")
    if sys_load_zzattrib_stored_value(20, 0x1234) != 0x3030:
        raise AppImageError("unexpected SAFE ZZATTRIB stored value")
    if zzattrib_candidate_order_action(0, 1) != "sort_ver_text_descending":
        raise AppImageError("unexpected ZZATTRIB zero-value ordering")
    if zzattrib_candidate_order_action(1, 1) != "sort_ver_text_descending":
        raise AppImageError("unexpected ZZATTRIB one-value ordering")
    if zzattrib_candidate_order_action(2, 1) != "preserve_directory_scan_order":
        raise AppImageError("unexpected ZZATTRIB non-sort ordering")

    recovery_cases = (
        (True, True, False, False, 1),
        (True, False, False, False, 2),
        (False, False, True, False, 3),
        (False, False, False, True, 3),
        (False, False, False, False, 0),
    )
    recovery_matrix = []
    for journal, dvd_mec, boot_image, ecu_directory, expected in recovery_cases:
        actual = sys_load_recovery_class(
            journal,
            dvd_mec,
            boot_image,
            ecu_directory,
        )
        if actual != expected:
            raise AppImageError(
                "unexpected SYS_Load recovery class for "
                f"{journal, dvd_mec, boot_image, ecu_directory}: {actual}"
            )
        recovery_matrix.append(
            {
                "loading_journal_open": journal,
                "dvd_mechanism_directory_open": dvd_mec,
                "boot_image_open": boot_image,
                "ecu_directory_open": ecu_directory,
                "result": actual,
            }
        )

    return {
        "entry": {
            "state": 1,
            "state_name": "DSYS_LOAD_FNCSTS_NORMAL",
            "entry_handler_address": hex32(0x082D2344),
            "initialized_sys_load_mode": 1,
            "initialized_source_object": 7,
            "media_event": {
                "message_type": "0x07d0",
                "subtype": "0x01",
                "event_index": sys_load_event_index(0x07D0, 1),
                "handler_address": hex32(0x082D239C),
                "accepted_payload_offset": "0x1c",
                "accepted_payload_value": 2,
                "required_validator_result": 1,
                "action": sys_load_normal_media_action(2, 1),
            },
            "selected_source_object": 6,
            "selected_source_meaning": "DVD",
            "next_state": 3,
            "next_state_name": "DSYS_LOAD_FNCSTS_FILE_READING",
        },
        "candidate_pipeline": [
            {
                "state": 3,
                "name": "DSYS_LOAD_FNCSTS_FILE_READING",
                "entry_handler_address": hex32(0x082D2740),
                "required_paths": [ZZATTRIB_PATH, APP_PACKAGE_PATH],
                "successor": 4,
            },
            {
                "state": 4,
                "name": "DSYS_LOAD_FNCSTS_PRG_SUM_READING",
                "entry_handler_address": hex32(0x082D2988),
                "role": "read the projected candidate checksums",
                "successor": 5,
            },
            {
                "state": 5,
                "name": "DSYS_LOAD_FNCSTS_VOICE_STOP_WAIT",
                "entry_handler_address": hex32(0x082D2ADC),
                "ack_event_index": 2,
                "timeout_event_index": 16,
                "successor": 7,
            },
            {
                "state": 7,
                "name": "DSYS_LOAD_FNCSTS_LOADING_START_WAIT",
                "entry_handler_address": hex32(0x082D2C98),
                "hmi_event": "0x0069",
            },
        ],
        "operator_confirmation": {
            "hmi_handler_address": hex32(0x090C25A0),
            "accepted_action": 4,
            "ready_component_wrapper_address": hex32(0x082D0F7C),
            "message_type": "0x007d",
            "subtype": "0x00",
            "event_index": sys_load_event_index(0x007D, 0),
            "state_handler_address": hex32(0x082D2E54),
            "record_count_condition": "greater than zero",
            "next_state": 8,
            "next_state_name": "DSYS_LOAD_FNCSTS_BKUP_WAIT",
        },
        "backup_and_preprocess": {
            "backup": {
                "entry_handler_address": hex32(0x082D2EB4),
                "request_destination": "SYS_ctrl",
                "request_type": "0x008c",
                "response_type": "0x008e",
                "response_event_index": sys_load_event_index(0x008E, 0),
                "response_handler_address": hex32(0x082D2F50),
                "next_state": 11,
            },
            "preprocess": {
                "entry_handler_address": hex32(0x082D31AC),
                "notification_type": "0x00a8",
                "maximum_registered_tasks": 4,
                "timeout_ms": 10000,
                "ack_event_index": sys_load_event_index(0x007D, 8),
                "ack_handler_address": hex32(0x082D325C),
                "timeout_event_index": 16,
                "timeout_handler_address": hex32(0x082D32EC),
                "convergence": "enter state 12 after all acknowledgements or timeout",
            },
        },
        "pld_request": {
            "state": 12,
            "state_name": "DSYS_LOAD_FNCSTS_LOADING",
            "entry_handler_address": hex32(0x082D3358),
            "destination": "PLD_Mgr",
            "message_type": "0x00c8",
            "message_builder_address": hex32(0x082D15F8),
            "message_fields": [
                {"offset": "0x0c", "value": "SYS_Load mode"},
                {"offset": "0x10", "value": "source object"},
                {"offset": "0x14", "value": "source path pointer"},
                {"offset": "0x18", "value": "selected candidate record pointer"},
                {"offset": "0x1c", "value": "four-byte auxiliary selector"},
            ],
            "operator_values": {
                "sys_load_mode": 1,
                "source_object": 6,
                "source_meaning": "DVD",
                "source_path": "/ZZPROG/X2J",
            },
            "pld_handler_address": hex32(0x082DE8D0),
            "pld_mode_map": [
                {
                    "sys_load_modes": [0, 1],
                    "pld_load_mode": pld_load_mode_for_sys_load_mode(1),
                },
                {"sys_load_modes": [2], "pld_load_mode": 1},
                {"sys_load_modes": [3], "pld_load_mode": 3},
                {"sys_load_modes": [4], "pld_load_mode": 4},
                {"sys_load_modes": [11], "pld_load_mode": 5},
                {"sys_load_modes": "all other values", "pld_load_mode": 6},
            ],
            "bound_operator_pld_load_mode": pld_load_mode_for_sys_load_mode(1),
        },
        "mode_binding": {
            "storage_address": hex32(0x0A6825F4),
            "getter_address": hex32(0x082D18B0),
            "setter_address": hex32(0x082D18C4),
            "normal_route_sys_load_mode": 1,
            "normal_route_pld_load_mode": 0,
            "exact_word_occurrences": word_occurrences,
            "interpretation": (
                "The normal-state entry writes SYS_Load mode 1. The successful DVD route "
                "does not invoke the source initializer or the recovery-only direct mode-0 "
                "setter before state 12 reads that field. PLD_Mgr maps mode 1 to PLD mode 0."
            ),
        },
        "recovery_separation": {
            "check_sender_address": hex32(0x082C8984),
            "classifier_address": hex32(0x082C8CB4),
            "message_type": "0x00a5",
            "state": 2,
            "state_name": "DSYS_LOAD_FNCSTS_LOAD_MODE_CHECK",
            "state_entry_handler_address": hex32(0x082D242E),
            "result_handler_address": hex32(0x082D2534),
            "paths": [item["text"] for item in recovery_strings]
            + [LOADING_JOURNAL_PATH],
            "classification_matrix": recovery_matrix,
            "result_one_action": {
                "sys_load_mode": 0,
                "next_state": 16,
                "next_state_name": "DSYS_LOAD_FNCSTS_SAFE_VOICE_STOP_WAIT",
            },
            "safe_candidate_pipeline": [
                {
                    "state": 16,
                    "name": "DSYS_LOAD_FNCSTS_SAFE_VOICE_STOP_WAIT",
                    "ack_event_index": 2,
                    "ack_handler_address": hex32(0x082D3AC4),
                    "timeout_event_index": 16,
                    "timeout_handler_address": hex32(0x082D3AE8),
                    "successor": 17,
                },
                {
                    "state": 17,
                    "name": "DSYS_LOAD_FNCSTS_SAFE_LOADING_START_WAIT",
                    "entry_handler_address": hex32(0x082D3B0C),
                    "ack_event_index": 6,
                    "ack_handler_address": hex32(0x082D3B48),
                    "timeout_event_index": 16,
                    "timeout_handler_address": hex32(0x082D3B6C),
                    "successor": 18,
                },
                {
                    "state": 18,
                    "name": "DSYS_LOAD_FNCSTS_SAFE_BKUP_WAIT",
                    "entry_handler_address": hex32(0x082D2EB4),
                    "completion_event_index": 9,
                    "completion_handler_address": hex32(0x082D3B90),
                    "source_absent_successor": sys_load_safe_backup_next_state(7, 0),
                    "mode_0_dvd_successor": sys_load_safe_backup_next_state(6, 0),
                },
                {
                    "state": 19,
                    "name": "DSYS_LOAD_FNCSTS_SAFE_MEDIA_IN_WAIT",
                    "entry_handler_address": hex32(0x082D3BEC),
                    "initialized_source_object": 7,
                    "media_event_index": 1,
                    "media_event_handler_address": hex32(0x082D3C2C),
                    "accepted_payload_value": 2,
                    "selected_source_object": 6,
                    "successor": 20,
                },
                {
                    "state": 20,
                    "name": "DSYS_LOAD_FNCSTS_SAFE_FILE_READING",
                    "entry_handler_address": hex32(0x082D3D08),
                    "attribute_event_index": 5,
                    "attribute_handler_address": hex32(0x082D3E98),
                    "stored_attribute_marker": hex(sys_load_zzattrib_stored_value(20, 0)),
                    "reads_marker_from_payload": False,
                },
            ],
            "secondary_attribute_interpretation": (
                "The alternate ZZATTRIB handler is selected by state 20 in the SAFE recovery "
                "family. It ignores the payload's first word and stores 0x3030, so that value "
                "is a synthetic recovery-route marker rather than observed package metadata."
            ),
            "interpretation": (
                "SYS_Load mode 0 is selected by the LOADING.DAT recovery classifier and "
                "enters the SAFE state family. It is not the ordinary operator DVD entry, and "
                "its state-20 attribute callback is the recovered source of marker 0x3030."
            ),
        },
        "verified_tables": tables,
        "verified_literals": literals,
        "verified_region_ids": [
            "system_recovery_check_sender",
            "system_recovery_directory_probe",
            "system_recovery_file_probe",
            "system_recovery_classifier",
            "system_load_ready_component",
            "system_load_pld_message_builder",
            "system_load_mode_accessors",
            "system_load_normal_entry",
            "system_load_dvd_media_event",
            "system_load_recovery_check_entry",
            "system_load_recovery_result",
            "package_probe_primary",
            "package_probe_secondary",
            "system_load_voice_stop_entry",
            "system_load_voice_stop_ack",
            "system_load_loading_start_entry",
            "hmi_program_load_confirmation",
            "system_load_ready_component_handler",
            "system_load_backup_request",
            "system_load_backup_complete",
            "system_load_preprocess_entry",
            "system_load_preprocess_ack",
            "system_load_preprocess_timeout",
            "system_load_pld_request",
            "pld_load_request_handler",
            "system_load_safe_voice_stop_ack",
            "system_load_safe_voice_stop_timeout",
            "system_load_safe_loading_start_entry",
            "system_load_safe_loading_start_ack",
            "system_load_safe_loading_start_timeout",
            "system_load_safe_backup_complete",
            "system_load_safe_media_wait_entry",
            "system_load_safe_media_event",
            "package_entry_secondary",
        ],
        "boundary": (
            "The exact owned X2J APP binds the stock operator DVD route to SYS_Load mode 1 "
            "and PLD load mode 0. The restart contract binds the final APP power transition "
            "separately. Target X2J BOT behavior and hardware execution remain unresolved "
            "boundaries."
        ),
    }


def verify_restart_contract(
    data: bytes,
    mapping: AddressMap,
    strings_by_category: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    root_literals = [
        verify_literal(data, mapping, spec) for spec in ROOT_SYSTEM_TASK_LITERALS
    ]
    reboot_literals = [
        verify_literal(data, mapping, spec) for spec in SYSTEM_REBOOT_LITERALS
    ]
    ctrl_literals = [
        verify_literal(data, mapping, spec) for spec in SYSTEM_CTRL_DISPATCH_LITERALS
    ]
    power_literals = [
        verify_literal(data, mapping, spec)
        for spec in SYSTEM_POWER_REBOOT_LITERALS
    ]
    completion_literals = [
        verify_literal(data, mapping, spec)
        for spec in SYSTEM_POWER_COMPLETION_LITERALS
    ]
    low_level_literals = [
        verify_literal(data, mapping, spec)
        for spec in SYSTEM_LOW_LEVEL_RESET_LITERALS
    ]
    load_literals = [
        verify_literal(data, mapping, spec) for spec in SYS_LOAD_RESTART_LITERALS
    ]
    drive_info_literals = [
        verify_literal(data, mapping, spec)
        for spec in SYS_LOAD_DRIVE_INFO_LITERALS
    ]
    dvd_recognition_status_table = verify_u32_table(
        data,
        mapping,
        DVD_RECOGNITION_STATUS_TABLE,
    )
    dvd_mechanism_handler_table = verify_u32_table(
        data,
        mapping,
        DVD_MECHANISM_HANDLER_TABLE,
    )
    drive_info_change_statuses = drive_info_change_mask_statuses(0x36)
    if drive_info_change_statuses != [
        (0x02, "RECOGCOMP"),
        (0x04, "EJECTWAY"),
        (0x10, "NODISC"),
        (0x20, "LOADINGWAY"),
    ]:
        raise AppImageError("unexpected SYS_Load DriveInfo change mask semantics")
    if DVD_RECOGNITION_STATUS_TABLE.values[5:7] != (0x10, 0x20):
        raise AppImageError("unexpected DVD recognition-status publisher table")
    if DVD_MECHANISM_HANDLER_TABLE.values[3] != 0x084800A4:
        raise AppImageError("unexpected DVD NODISC producer handler")
    if DVD_MECHANISM_HANDLER_TABLE.values[8:10] != (0x084803F0, 0x08480444):
        raise AppImageError("unexpected DVD LOADINGWAY producer handlers")

    root_tasks = []
    for name, name_address, entry_address, control_address in ROOT_SYSTEM_TASKS:
        expected_name = name.encode("ascii") + b"\x00"
        name_offset = mapping.address_to_offset(name_address, len(expected_name))
        if data[name_offset : name_offset + len(expected_name)] != expected_name:
            raise AppImageError(f"root system task name mismatch for {name}")
        mapping.address_to_offset(entry_address, 2)
        root_tasks.append(
            {
                "name": name,
                "name_address": hex32(name_address),
                "entry_address": hex32(entry_address),
                "control_address": hex32(control_address),
            }
        )

    state_tables = [
        verify_u32_table(data, mapping, SYS_LOAD_STATE_HANDLERS),
        verify_u32_table(data, mapping, SYS_LOAD_LOADING_TABLE),
        verify_u32_table(data, mapping, SYS_LOAD_LOADING_MEDIA_EJECT_TABLE),
        verify_u32_table(data, mapping, SYS_LOAD_LOADING_COMPLETE_TABLE),
        verify_u32_table(data, mapping, SYS_LOAD_UPLOAD_COMPLETE_TABLE),
    ]
    state_names = verify_sys_load_state_names(data, mapping)
    power_callers = verify_u32_table(data, mapping, SYSTEM_POWER_REBOOT_CALLERS)
    power_state_tables = [
        verify_u32_table(data, mapping, spec)
        for spec in (
            SYSTEM_CTRL_HIGH_STATE_TABLES,
            SYSTEM_CTRL_POWER_LOW_STATE_TABLES,
            SYSTEM_CTRL_POWER_LOW2_HANDLERS,
            SYSTEM_CTRL_POWER_LOW3_HANDLERS,
            SYSTEM_CTRL_POWER_LOW4_HANDLERS,
        )
    ]

    event_inputs = (
        (0x007D, 0, 6),
        (0x007D, 1, 7),
        (0x007D, 2, 2),
        (0x007D, 3, 3),
        (0x007D, 4, 10),
        (0x007D, 5, 12),
        (0x007D, 6, 13),
        (0x007D, 7, 14),
        (0x007D, 8, 15),
        (0x07D0, 1, 1),
        (0x00A0, 0x14, 16),
        (0x00A3, 0, 4),
        (0x00A4, 0, 5),
        (0x00A5, 0, 11),
        (0x00CD, 0, 8),
        (0x008E, 0, 9),
    )
    event_map = []
    for message_type, subtype, expected_index in event_inputs:
        actual_index = sys_load_event_index(message_type, subtype)
        if actual_index != expected_index:
            raise AppImageError(
                f"unexpected SYS_Load event mapping for 0x{message_type:04x}/"
                f"0x{subtype:02x}: {actual_index}"
            )
        event_map.append(
            {
                "message_type": f"0x{message_type:04x}",
                "subtype": f"0x{subtype:02x}",
                "event_index": actual_index,
            }
        )

    ctrl_event_inputs = (
        (0x7595, 0, None, 1),
        (0x0091, 0, None, 2),
        (0x00A0, 0x0D, None, 3),
        (0x00A1, 0, 0x00010000, 4),
        (0x00A0, 0x0A, None, 5),
        (0x0064, 0, None, 6),
        (0x008D, 0, None, 7),
    )
    ctrl_event_map = []
    for message_type, subtype, payload_signature, expected_index in ctrl_event_inputs:
        actual_index = sys_ctrl_event_index(
            message_type,
            subtype,
            payload_signature,
        )
        if actual_index != expected_index:
            raise AppImageError(
                f"unexpected SYS_ctrl event mapping for 0x{message_type:04x}/"
                f"0x{subtype:02x}: {actual_index}"
            )
        ctrl_event_map.append(
            {
                "message_type": f"0x{message_type:04x}",
                "subtype": f"0x{subtype:02x}",
                "payload_signature": (
                    hex32(payload_signature)
                    if payload_signature is not None
                    else None
                ),
                "event_index": actual_index,
            }
        )

    selected_power_handlers = {
        "reboot_request": system_ctrl_power_handler_address(3, 6),
        "shutdown_wait_entry": system_ctrl_power_handler_address(4, 0),
        "shutdown_ack": system_ctrl_power_handler_address(4, 4),
        "shutdown_timeout": system_ctrl_power_handler_address(4, 5),
        "restart_entry": system_ctrl_power_handler_address(2, 0),
    }
    expected_power_handlers = {
        "reboot_request": 0x082CC124,
        "shutdown_wait_entry": 0x082CC23C,
        "shutdown_ack": 0x082CB870,
        "shutdown_timeout": 0x082CB9A4,
        "restart_entry": 0x082CBD98,
    }
    if selected_power_handlers != expected_power_handlers:
        raise AppImageError(
            f"unexpected SYS_ctrl power handler selection: {selected_power_handlers}"
        )

    power_paths = {
        "no_stage3_recipient": system_power_reboot_path(
            caller_allowed=True,
            group1_pending=False,
            group2_pending=False,
            stage3_request_sent=False,
            terminal_event=None,
        ),
        "stage3_ack": system_power_reboot_path(
            caller_allowed=True,
            group1_pending=False,
            group2_pending=False,
            stage3_request_sent=True,
            terminal_event="ack",
        ),
        "stage3_timeout": system_power_reboot_path(
            caller_allowed=True,
            group1_pending=False,
            group2_pending=False,
            stage3_request_sent=True,
            terminal_event="timeout",
        ),
    }
    if not all(path["finalizer_reached"] for path in power_paths.values()):
        raise AppImageError("reviewed SYS power terminal path does not reach finalizer")

    restart_physical_address = sh4_physical_address(APP_RESTART_VECTOR)
    if restart_physical_address != BOT_RESTART_VECTOR_OFFSET:
        raise AppImageError("APP restart vector does not resolve to BOT offset 0x30")

    completion_media_actions = {
        "post_eject_status": sys_load_completion_media_action(6, 0x10),
        "eject_request_status": sys_load_completion_media_action(6, 0x20),
        "non_dvd_source": sys_load_completion_media_action(1, 0x10),
    }
    if completion_media_actions != {
        "post_eject_status": "request_system_reboot",
        "eject_request_status": "request_disc_eject",
        "non_dvd_source": "stay",
    }:
        raise AppImageError("unexpected SYS_Load completion media actions")
    completion_auto_eject_actions = {
        "safe_recovery_marker": sys_load_loading_result_eject_action(1, 0x3030, 6),
        "primary_attribute_zero": sys_load_loading_result_eject_action(1, 0, 6),
        "non_dvd_source": sys_load_loading_result_eject_action(1, 0x3030, 1),
        "requester_mode": sys_load_loading_result_eject_action(11, 0x3030, 6),
    }
    if completion_auto_eject_actions != {
        "safe_recovery_marker": "request_disc_eject",
        "primary_attribute_zero": "no_eject",
        "non_dvd_source": "no_eject",
        "requester_mode": "no_eject",
    }:
        raise AppImageError("unexpected SYS_Load completion eject actions")

    return {
        "root_system_tasks": {
            "initializer_address": hex32(0x082116E4),
            "tasks": root_tasks,
            "verified_literals": root_literals,
            "relationship": (
                "The root initializer creates SYS_shell and SYS_ctrl independently of the "
                "PLD task descriptor table."
            ),
        },
        "system_load_dispatch": {
            "state_selector_address": hex32(0x082D1DA8),
            "event_mapper_address": hex32(0x082D1DE0),
            "event_map": event_map,
            "state_names": state_names,
            "verified_tables": state_tables,
        },
        "program_load_completion": {
            "loading_result": {
                "handler_address": hex32(0x082D3534),
                "event_index": 8,
                "message_type": "0x00cd",
                "ordinary_modes": {
                    "condition": "load mode is outside 11..13",
                    "action": sys_load_loading_result_action(2),
                    "next_state": 14,
                    "next_state_name": "DSYS_LOAD_FNCSTS_LOADING_COMP",
                },
                "modes_11_through_13": {
                    "action": sys_load_loading_result_action(11),
                    "next_state": 1,
                    "next_state_name": "DSYS_LOAD_FNCSTS_NORMAL",
                },
            },
            "acknowledgement_chain": [
                {
                    "producer": "PLD_Mgr",
                    "address": hex32(0x082DE23C),
                    "action": "map PLD result to 0..3 and send HMI event 0x68",
                },
                {
                    "producer": "HMI",
                    "address": hex32(0x090C267C),
                    "action": (
                        "render the result and call SYS_Load_readyCompRestart at "
                        "0x082d0f94"
                    ),
                },
                {
                    "producer": "SYS_Load_readyCompRestart",
                    "address": hex32(0x082D0F94),
                    "message_type": "0x007d",
                    "subtype": "0x01",
                    "event_index": sys_load_event_index(0x007D, 1),
                },
            ],
            "timer_fallback": {
                "state_entry_address": hex32(0x082D3760),
                "timeout_ms": 5000,
                "message_type": "0x00a0",
                "subtype": "0x14",
                "event_index": sys_load_event_index(0x00A0, 0x14),
            },
            "ack_and_timeout_handler_equivalence": {
                "ack_handler_address": hex32(0x082D37F8),
                "timeout_handler_address": hex32(0x082D3920),
                "byte_identical": True,
                "behavior": "cancel the timer and apply the same load-mode branch",
            },
            "mode_1_restart_owner": {
                "state": 14,
                "state_name": "DSYS_LOAD_FNCSTS_LOADING_COMP",
                "event_index": sys_load_event_index(0x07D0, 1),
                "event_message": {
                    "type": "0x07d0",
                    "subtype": "0x01",
                    "payload_offset": "0x1c",
                },
                "handler_address": hex32(0x082D3788),
                "required_source_object": 6,
                "source_meaning": "DVD",
                "source_getter_address": hex32(0x082D1D80),
                "payload_actions": {
                    "0x10": completion_media_actions["post_eject_status"],
                    "0x20": completion_media_actions["eject_request_status"],
                    "other": "stay",
                },
                "reboot_request_address": hex32(0x082BE0E4),
                "disc_eject_request": {
                    "address": hex32(0x0848B1FC),
                    "diagnostic_name": "IOM_Dsp_ejectDisc",
                    "message_type": "0x04da",
                    "message_subtype": "0x1008",
                    "destination_control_address": hex32(0x0CBFECC4),
                },
                "interpretation": (
                    "SYS_Load owns the ordinary mode-1 restart after the DVD object-change "
                    "event reaches completion state 14 with NODISC payload 0x10. "
                    "LOADINGWAY payload 0x20 requests disc eject through the same state "
                    "handler."
                ),
            },
            "drive_info_event_contract": {
                "initializer_address": hex32(0x082D067C),
                "registered_types": [
                    {
                        "type": 0,
                        "name": DRIVE_INFO_TYPE_NAMES[0],
                        "event_parameter": "0x01",
                    },
                    {
                        "type": 1,
                        "name": DRIVE_INFO_TYPE_NAMES[1],
                        "event_parameter": "0x11",
                    },
                ],
                "type_name_evidence": strings_by_category["drive_info_type"],
                "change_status_mask": "0x36",
                "subscribed_statuses": [
                    {"value": f"0x{value:02x}", "name": name}
                    for value, name in drive_info_change_statuses
                ],
                "recognition_status_name_evidence": strings_by_category[
                    "drive_info_status"
                ],
                "dvd_status_writer": {
                    "address": hex32(0x0847F500),
                    "object_writer_address": hex32(0x083A47BC),
                    "value_table": dvd_recognition_status_table,
                    "mechanism_handler_table": dvd_mechanism_handler_table,
                    "nodisc_producer": {
                        "address": hex32(0x084800A4),
                        "writer_index": 5,
                        "published_value": "0x10",
                        "published_name": drive_info_recognition_status_name(0x10),
                    },
                    "loadingway_producers": [
                        {
                            "address": hex32(address),
                            "writer_index": 6,
                            "published_value": "0x20",
                            "published_name": drive_info_recognition_status_name(0x20),
                        }
                        for address in (0x084803F0, 0x08480444)
                    ],
                },
                "conditional_completion_handshake": [
                    {
                        "payload": "0x20",
                        "status": drive_info_recognition_status_name(0x20),
                        "action": completion_media_actions["eject_request_status"],
                    },
                    {
                        "payload": "0x10",
                        "status": drive_info_recognition_status_name(0x10),
                        "action": completion_media_actions["post_eject_status"],
                    },
                ],
                "verified_literals": drive_info_literals,
                "boundary": (
                    "The exact APP binds both payload values to canonical DriveInfo names, "
                    "the DVD publisher table, and concrete producer handlers. Static code "
                    "does not establish the runtime delay or guarantee that the owned X2J "
                    "mechanism emits LOADINGWAY followed by NODISC for every update disc."
                ),
            },
            "loading_result_auto_eject": {
                "handler_address": hex32(0x082D3534),
                "condition": {
                    "load_mode": "outside 11..13",
                    "attribute_storage_address": hex32(0x0A6825F0),
                    "attribute_value": "0x3030",
                    "attribute_source": "synthetic SAFE_FILE_READING route marker",
                    "source_object": 6,
                },
                "action": completion_auto_eject_actions["safe_recovery_marker"],
                "zero_attribute_action": completion_auto_eject_actions[
                    "primary_attribute_zero"
                ],
                "boundary": (
                    "The direct automatic-eject branch requires the synthetic SAFE recovery "
                    "marker 0x3030. Exact package bytes remain separate evidence and do not "
                    "select this marker-producing callback."
                ),
            },
            "loading_complete_mode_actions": [
                {
                    "load_modes": [2, 3, 4],
                    "selected_component_index": 0,
                    "action": sys_load_loading_complete_action(2, 0, 7),
                },
                {
                    "load_modes": [2, 3, 4],
                    "selected_component_index": "nonzero",
                    "action": sys_load_loading_complete_action(2, 1, 7),
                },
                {
                    "load_modes": [6, 7, 8, 9, 10],
                    "selected_component_index": "any",
                    "action": sys_load_loading_complete_action(6, 0, 7),
                    "next_state": 15,
                    "next_state_name": "DSYS_LOAD_FNCSTS_UPLOAD_COMP_WAIT",
                },
                {
                    "load_modes": [0, 1, 5, 11, 12, 13],
                    "selected_component_index": "any",
                    "action": sys_load_loading_complete_action(1, 0, 7),
                },
            ],
            "upload_complete_wait": {
                "entry_address": hex32(0x082D3990),
                "ack_handler_address": hex32(0x082D3A00),
                "message_type": "0x007d",
                "subtype": "0x06",
                "event_index": sys_load_event_index(0x007D, 6),
                "action": sys_load_upload_complete_action(13),
            },
            "media_eject_state": {
                "state": 13,
                "name": "DSYS_LOAD_FNCSTS_LOADING_MEDIA_EJECT",
                "role": (
                    "handle an interrupted load while the selected medium is absent and "
                    "resume loading after reinsertion"
                ),
                "normal_completion_restart_trigger": False,
            },
            "verified_literals": load_literals,
        },
        "system_reboot_request": {
            "address": hex32(0x082BE0E4),
            "persistent_marker": {
                "address": hex32(0xB5FFFF84),
                "word_little_endian": "0x544f4f42",
                "ascii": "BOOT",
            },
            "message": {
                "destination_control_address": hex32(0x0CBFECD8),
                "destination_task": "SYS_ctrl",
                "type": "0x0064",
                "timeout_ms": 5000,
            },
            "optional_hook_address": hex32(0x0D1B3C38),
            "send_failure_path": {
                "condition": "message sender returns -1",
                "release_argument": -1,
                "delay_argument": 30,
                "reset_wrapper_address": hex32(0x0820BD1C),
                "converges_with_system_power_finalizer": True,
            },
            "verified_literals": reboot_literals,
        },
        "system_ctrl_power_dispatch": {
            "event_mapper_address": hex32(0x082CA21E),
            "dispatcher_address": hex32(0x082CA538),
            "handler_selector_address": hex32(0x082CA164),
            "transition_dispatch_address": hex32(0x082CA400),
            "event_map": ctrl_event_map,
            "power_high_state": 4,
            "selected_handlers": {
                key: hex32(value) for key, value in selected_power_handlers.items()
            },
            "transition_result_2": {
                "meaning": "low-state change",
                "entry_event_index": 0,
                "sequence": [
                    "save the prior low state",
                    "select and call event 0 for the requested low state",
                    "commit the requested low state",
                ],
            },
            "verified_tables": power_state_tables,
            "verified_literals": ctrl_literals,
        },
        "system_power_reboot_handler": {
            "address": hex32(0x082CC124),
            "allowed_callers": {
                "table": power_callers,
                "identified": [
                    {"name": "SYS_ctrl", "control_address": hex32(0x0CBFECD8)},
                    {"name": "PLD_Mgr", "control_address": hex32(0x0CBFEBC4)},
                    {
                        "name": "unidentified_control_block",
                        "control_address": hex32(0x0CBFED68),
                    },
                    {"name": "SYS_shell", "control_address": hex32(0x0CBFE488)},
                ],
            },
            "accepted_transition": {
                "precondition": "neither shutdown group 1 nor group 2 is pending",
                "release_mask": "0x00300000",
                "request_argument": 1,
                "deadline_ticks": 80000,
                "stored_state": 4,
                "transition_result": 2,
            },
            "stage3_terminal_paths": {
                "request_group": 3,
                "ack_event": {
                    "event_index": 4,
                    "handler_address": hex32(0x082CB870),
                    "message_stage": 3,
                },
                "timeout_event": {
                    "event_index": 5,
                    "handler_address": hex32(0x082CB9A4),
                },
                "stage3_completion_address": hex32(0x082CA0F4),
                "stage3_release_mask": "0x00400000",
                "next_low_state": 2,
                "restart_entry_address": hex32(0x082CBD98),
                "restart_entry_condition": "saved previous low state equals 4",
                "restart_entry_deadline_ticks": 20000,
                "terminal_models": power_paths,
            },
            "verified_literals": power_literals,
            "completion_verified_literals": completion_literals,
        },
        "app_to_bot_restart": {
            "system_power_finalizer": {
                "address": hex32(0x082CA880),
                "release_argument": -1,
                "delay_argument": 30,
                "reset_wrapper_address": hex32(0x0820BD1C),
            },
            "reset_wrapper": {
                "address": hex32(0x0820BD1C),
                "optional_callback_pointer_address": hex32(0x0CBFEAD4),
                "low_level_reset_address": hex32(0x080037A0),
                "low_level_argument": 0,
            },
            "low_level_reset": {
                "address": hex32(0x080037A0),
                "prepare_wrapper_address": hex32(0x080047E0),
                "prepare_argument": 1,
                "restart_argument_expression": "input | 0x0a",
                "restart_argument": "0x0000000a",
                "call_target": hex32(APP_RESTART_VECTOR),
                "target_region": "SH-4 P2 uncached alias",
                "physical_address": hex32(restart_physical_address),
                "bot_file_offset": hex_offset(BOT_RESTART_VECTOR_OFFSET),
            },
            "verified_literals": low_level_literals,
            "cross_image_evidence": "refs/firmware-package-evidence.json",
            "interpretation": (
                "The owned X2J APP calls the uncached alias of physical address 0x30. "
                "The acquired European BOT images are verified separately at that exact "
                "file-backed vector."
            ),
        },
        "verified_region_ids": [
            "root_system_task_creation",
            "system_reboot_request",
            "system_ctrl_event_mapper",
            "system_ctrl_handler_selector",
            "system_ctrl_transition_dispatch",
            "system_ctrl_dispatch",
            "system_power_reboot_handler",
            "system_power_stage3_request",
            "system_power_ack_tracker",
            "system_power_ack_handler",
            "system_power_timeout_handler",
            "system_power_stage3_completion",
            "system_ctrl_state_change_result",
            "system_power_shutdown_wait_entry",
            "system_power_restart_entry",
            "system_power_finalizer",
            "system_reset_wrapper",
            "system_low_level_reset",
            "system_reset_prepare_wrapper",
            "system_reset_prepare_uncached_body",
            "system_load_ready_component_restart",
            "system_load_state_dispatch",
            "system_load_event_mapper",
            "system_load_drive_info_object_resolver",
            "system_load_drive_info_change_registration",
            "system_load_drive_info_initializer",
            "drive_info_type_debug_selector",
            "drive_info_recognition_status_debug",
            "dvd_recognition_status_writer",
            "dvd_nodisc_status_producer",
            "dvd_loadingway_status_producer_state_9",
            "dvd_loadingway_status_producer_state_7",
            "system_load_loading_result",
            "system_load_loading_complete_entry",
            "system_load_loading_complete_media_event",
            "system_load_loading_complete_ack",
            "system_load_loading_complete_result",
            "system_load_loading_complete_timeout",
            "system_load_upload_complete_entry",
            "system_load_upload_complete_ack",
            "iom_display_eject_disc",
            "pld_completion_hmi_notification",
            "hmi_program_load_completion",
        ],
        "boundary": (
            "The exact owned X2J APP establishes the ordinary mode-1 completion-media "
            "restart owner, the SYS_ctrl power shutdown branches, finalizer, reset wrapper, "
            "and direct call to P2 address 0xa0000030. That address resolves to physical BOT "
            "offset 0x30, not to the separate BOT reset primitive at 0x32b98. No target X2J "
            "BOT image is available, so the code executed at offset 0x30 on the owned target "
            "remains unverified."
        ),
    }


def find_aligned_word_addresses(
    data: bytes,
    mapping: AddressMap,
    value: int,
) -> list[int]:
    """Return every naturally aligned image address whose stored word equals value."""
    pattern = struct.pack("<I", value & MASK32)
    hits: list[int] = []
    start = 0
    while True:
        index = data.find(pattern, start)
        if index < 0:
            break
        if index % 4 == 0:
            hits.append(mapping.offset_to_address(index, 4))
        start = index + 1
    return hits


def find_pc_relative_branch_sites(
    data: bytes,
    mapping: AddressMap,
    target_address: int,
) -> list[dict[str, Any]]:
    """Return every SH-4 bsr or bra site whose displacement reaches target_address."""
    reach = 1 << SH4_PC_RELATIVE_DISPLACEMENT_BITS
    span = reach + 0x10
    first = max(0, mapping.address_to_offset(target_address, 2) - span)
    last = min(mapping.size_bytes - 2, mapping.address_to_offset(target_address, 2) + span)
    sites: list[dict[str, Any]] = []
    for offset in range(first - (first % 2), last + 1, 2):
        word = read_u16(data, offset)
        opcode = word & 0xF000
        if opcode not in (SH4_BSR_OPCODE, SH4_BRA_OPCODE):
            continue
        displacement = word & (reach - 1)
        if displacement & (reach >> 1):
            displacement -= reach
        site_address = mapping.offset_to_address(offset, 2)
        if site_address + 4 + displacement * 2 != target_address:
            continue
        sites.append(
            {
                "address": hex32(site_address),
                "instruction": "bsr" if opcode == SH4_BSR_OPCODE else "bra",
            }
        )
    return sites


def verify_unreferenced_entry(
    data: bytes,
    mapping: AddressMap,
    identifier: str,
    address: int,
) -> dict[str, Any]:
    """Confirm that no literal pool or reachable branch selects the given entry."""
    pools = find_aligned_word_addresses(data, mapping, address)
    branches = find_pc_relative_branch_sites(data, mapping, address)
    if pools or branches:
        raise AppImageError(
            f"{identifier} at {hex32(address)} is referenced by "
            f"{len(pools)} literal pools and {len(branches)} branch sites"
        )
    return {
        "id": identifier,
        "address": hex32(address),
        "literal_pool_reference_count": 0,
        "pc_relative_branch_site_count": 0,
        "reachable_in_image": False,
    }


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
                    "setter_address": hex32(
                        STARTUP_GATE_REGION_GENERIC_SETTER_ADDRESS
                    ),
                    "getter_address": hex32(
                        STARTUP_GATE_REGION_GENERIC_GETTER_ADDRESS
                    ),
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


def verify_transport_contract(
    data: bytes,
    mapping: AddressMap,
    strings_by_category: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    literals = [verify_literal(data, mapping, spec) for spec in TRANSPORT_LITERALS]
    usb_state_tables = [verify_u32_table(data, mapping, spec) for spec in USB_STATE_TABLES]
    transitions = [
        verify_device_transition(data, mapping, spec)
        for spec in PACKAGE_DEVICE_TRANSITIONS
    ]
    observed_devices = sorted({item["selected_device"] for item in transitions})
    if observed_devices != [1, 6, 7]:
        raise AppImageError(
            f"unexpected package-device transition set: {observed_devices}"
        )

    startup_gates = verify_startup_gate_establishment(data, mapping)

    boot_modes = []
    for masked in sorted(BOOT_MODE_MAP):
        decoded = decode_boot_mode((~masked) & 0xFFFF)
        boot_modes.append(
            {
                "masked_value": f"0x{decoded['masked_value']:02x}",
                "mode": decoded["mode"],
                "code": f"0x{decoded['code']:02x}",
            }
        )

    return {
        "pldck_boot_comparison": {
            "command": "pldck",
            "registry_handler_address": hex32(0x082DAF74),
            "device_mapping": [
                {
                    "command_device": device,
                    "description": description,
                    "internal_object": pldck_device_to_object(device),
                }
                for device, description in ((1, "DVD"), (2, "legacy CF"))
            ],
            "accepted_operation_id": 1,
            "operation_scope": "compare BOOT area",
            "list_handler_address": hex32(0x082DB210),
            "selected_compare_handler_address": hex32(0x082DB09C),
            "strings": strings_by_category["pldck"]
            + strings_by_category["diagnostic_media"],
            "boundary": (
                "The command enumerates or compares BOOT candidates. It does not enter the "
                "normal full-package install state machine."
            ),
        },
        "pld_object_api": {
            "handler_address": hex32(0x082E2444),
            "data_volume_getter_address": hex32(0x083A467C),
            "device_to_backend_index": [
                {
                    "internal_object": device,
                    "backend_index": pld_object_backend_index(device),
                    "backend_name": data_volume_slot_name(
                        pld_object_backend_index(device)
                    ),
                }
                for device in (6, 5, 1)
            ],
            "interpretation": {
                "6": "DVD DataVol slot 0",
                "5": "legacy CF DataVol slot 1",
                "1": "HDD DataVol slot 2",
            },
            "usb_data_volume_slot": 3,
            "usb_reachable_by_stock_pld_object_map": False,
        },
        "data_volume_media_map": {
            "get_object_address": hex32(0x083A467C),
            "table_lookup_address": hex32(0x083A4CA0),
            "object_table_address": hex32(0x0A884B78),
            "slots": [
                {
                    "slot": slot,
                    "name": data_volume_slot_name(slot),
                    "consumers": consumers,
                }
                for slot, consumers in (
                    (0, ["PLD object 6", "MUM DVD object"]),
                    (1, ["PLD object 5"]),
                    (2, ["PLD object 1", "MUM HDD object"]),
                    (3, ["USB manager", "MUM USB object"]),
                )
            ],
            "pld_object_5_slot": 1,
            "usb_manager_slot": 3,
            "pld_object_5_is_usb": False,
            "stock_pld_maps_any_object_to_usb": False,
            "usb_stack": {
                "manager_init_address": hex32(0x089D9280),
                "manager_object_init_address": hex32(0x089D98CC),
                "mass_storage_mount_address": hex32(0x084E9580),
                "mass_storage_worker_address": hex32(0x084E9BD4),
                "mount_entry": "catFsUsbMount2",
                "volume_mount_entry": "catFsUsbVolumeMount",
                "mass_storage_task": "USB2_mscd",
                "logical_root": USB_LOGICAL_ROOT,
            },
            "strings": strings_by_category["data_volume_media"]
            + strings_by_category["usb_storage"],
            "evidence_boundary": (
                "The MUM references establish the shared DVD, USB, and HDD DataVol slot names. "
                "They belong to the map-update subsystem and do not establish program-package "
                "acceptance from USB."
            ),
        },
        "usb_bootstrap_contract": {
            "status": (
                "stock interface evidence, descriptor-loader design, and relation to "
                "the separately hash-bound stage-0 fixture"
            ),
            "observed_stock_interfaces": {
                "data_volume_slot": USB_DATA_VOLUME_SLOT,
                "get_object_address": hex32(0x083A467C),
                "read_recognition_status_address": hex32(0x083A4964),
                "read_media_type_address": hex32(0x083A4880),
                "eligibility_consumer_address": hex32(0x08F42CBC),
                "eligibility_expression": (
                    "(recognition_status & 0x00000002) != 0 and "
                    "media_type in {0x00000008, 0x00000009}"
                ),
                "canonical_ready_status": hex32(USB_CANONICAL_READY_STATUS),
                "accepted_media_types": [
                    hex32(media_type) for media_type in USB_ACCEPTED_MEDIA_TYPES
                ],
                "get_object_return_codes": {
                    "success": 0,
                    "slot_unavailable": -1,
                    "invalid_output_or_slot": -2,
                },
                "read_field_invalid_output_or_object": -2,
                "state_tables": usb_state_tables,
                "published_sequences": {
                    "recognition_success": [
                        "media type manager index 1 -> DataVol value 0x00000008",
                        "publish scanned media-data mask",
                        "recognition manager index 2 -> DataVol value 0x00000002",
                        "warning manager index 3 -> DataVol value 0x00000000",
                    ],
                    "recognition_failure": [
                        "recognition manager index 1 -> DataVol value 0x00000001",
                        "warning manager index 0 -> DataVol value 0x00000002",
                    ],
                    "removal": [
                        "recognition manager index 3 -> DataVol value 0x00000010",
                        "media type manager index 0 -> DataVol value 0x0000000b",
                        "clear and republish media-data mask",
                        "warning manager index 3 -> DataVol value 0x00000000",
                    ],
                },
            },
            "mount_lifecycle": {
                "worker_address": hex32(0x084E9BD4),
                "insert_callback_address": hex32(0x084E9984),
                "remove_callback_address": hex32(0x084E9A44),
                "entry_count": 16,
                "entry_stride_bytes": 0x58,
                "states": [
                    "INITIAL",
                    "MEDIUM_CHECK",
                    "MOUNTED",
                    "MOUNT_FAIL",
                    "DELETE_WAIT",
                ],
                "boundary": (
                    "Physical insertion is not file readiness. The worker creates the block "
                    "device, checks media, scans supported FAT partitions, mounts a volume, and "
                    "can publish a failure or removal before a bootstrap file is usable."
                ),
            },
            "namespace": {
                "logical_root": USB_LOGICAL_ROOT,
                "logical_root_attach_address": hex32(0x084E3AE8),
                "underlying_mount_device_prefix": USB_MOUNT_DEVICE_PREFIX,
                "stock_paths": [
                    "/x/CIC",
                    "/x/USERDATA",
                    "/x/userdata",
                ],
                "path_rule": (
                    "Use the logical /x namespace. Do not construct application paths from the "
                    "lower-level /usb mount-table device-name prefix."
                ),
                "strings": strings_by_category["usb_bootstrap"],
            },
            "stock_debug_marker": {
                "probe_address": hex32(0x089DA0A8),
                "path": USB_DEBUG_MARKER_PATH,
                "path_builder": "%s/%s",
                "stat_address": hex32(0x0933B0C0),
                "evaluated_before_normal_recognition": True,
                "present_branch": (
                    "Starts the dedicated USB debug mode with argument 2, creates a binary "
                    "semaphore, and waits with timeout -1 instead of publishing the normal "
                    "recognition-success sequence in this handler."
                ),
                "reuse_for_bootstrap": False,
                "boundary": (
                    "The marker proves a stock APP file probe under /x. The downstream path is "
                    "verified separately as a USB CDC TTY that suppresses normal recognition, "
                    "does not return to /x in the reviewed APP path, and exits through reboot. It "
                    "is a diagnostic console rather than a bootstrap file transport."
                ),
            },
            "selected_stage0": {
                "status": (
                    "assembled nondeployable fixture verified by "
                    "refs/app-mfd-ram-module-evidence.json"
                ),
                "path": USB_STAGE1_PATH,
                "format": "MFD1 fixed-RAM persistent-core container",
                "maximum_file_bytes": USB_STAGE1_MAXIMUM_FILE_BYTES,
                "usb_wrapper_address": hex32(0x082D9680),
                "worker_wrapper_address": hex32(0x082D96A8),
                "initialization_wrapper_address": hex32(0x082D97AC),
                "mfd_initialization_ready_offset": hex32(0x08),
                "usb_before_mfd_initialization": "reject without file input",
                "fixed_buffer": hex32(0x0ECCDF90),
                "fixed_entry": hex32(0x0ECCDF9C),
                "candidate_output_sha256": USB_STAGE0_FIXTURE_SHA256,
                "first_stage1_call_before_publication": True,
                "stage1_evidence": "refs/app-mfd-stage1-evidence.json",
                "stage1_payload_sha256": (
                    "b2c68d2d77b2d5ada6e8ffe51381e0debd3bf921d97eae48ba08a666a1fb8ed7"
                ),
                "contract": (
                    "Stage 0 preserves stock calls, reads and validates MFD1 in USB "
                    "Manager context, rechecks eligibility, synchronizes caches, and "
                    "calls the fixed entry before publishing it. Stage 1 validates and "
                    "replaces MFM1 development modules."
                ),
                "deployable": False,
            },
            "proposed_loader": {
                "payload_path": USB_BOOTSTRAP_PATH,
                "payload_format": "MFDP binary descriptor table, format version 1",
                "maximum_payload_bytes": USB_MAXIMUM_PAYLOAD_BYTES,
                "bounded_read_capacity_bytes": USB_BOUNDED_READ_CAPACITY,
                "readiness_gate": {
                    "recognition_status": hex32(USB_CANONICAL_READY_STATUS),
                    "media_types": [
                        hex32(media_type) for media_type in USB_ACCEPTED_MEDIA_TYPES
                    ],
                },
                "file_api": {
                    "stat": {
                        "address": hex32(0x0933B0C0),
                        "abi": "stat(path, output)",
                        "behavior": (
                            "Opens with flags 0 and mode 0, obtains file metadata, always "
                            "closes an opened descriptor, and returns -1 when open fails."
                        ),
                        "loader_use": False,
                    },
                    "open": {
                        "address": hex32(0x0933F560),
                        "abi": "open(path, flags, mode)",
                        "read_only_call": "open(path, 0, 0)",
                        "failure": "negative result",
                    },
                    "read": {
                        "address": hex32(0x0933FA40),
                        "abi": "read(descriptor, buffer, count)",
                        "observed_return": "forwards the underlying signed result",
                        "stock_consumer_rule": "accept only the exact requested count",
                        "loader_interpretation": (
                            "negative rejects, positive accumulates, and zero terminates "
                            "as EOF; stock line reader 0x0933d1c0 directly establishes "
                            "the zero-result termination case"
                        ),
                        "zero_result_eof_consumer": hex32(0x0933D1C0),
                    },
                    "close": {
                        "address": hex32(0x0933F940),
                        "abi": "close(descriptor)",
                        "success": 0,
                    },
                    "seek": {
                        "address": hex32(0x0933FB20),
                        "abi": "lseek(descriptor, offset, whence)",
                        "whence_values": [0, 1, 2],
                        "loader_use": False,
                    },
                    "independent_consumer": {
                        "reader_address": hex32(0x0848CF94),
                        "fixed_record_reader_address": hex32(0x0848D1A0),
                        "observation": (
                            "The stock DSP path opens with flags 0 and mode 0. Its fixed "
                            "reader requires an exact seek result and an exact read count."
                        ),
                    },
                    "bounded_read_rule": (
                        "Do not depend on an unresolved stat structure layout. Read through "
                        "EOF in bounded chunks into a 709-byte buffer and reject as soon as "
                        "the one-byte oversize sentinel is occupied. Stock function "
                        "0x0933d1c0 directly treats a zero read result as termination."
                    ),
                },
                "lifecycle_hook": {
                    "status": (
                        "hash-bound behavior-preserving no-op baseline; selected stage 0 "
                        "dispatches this contract through persistent stage 1"
                    ),
                    "usb_manager_insert_handler": hex32(0x089D9920),
                    "warning_writer_literal": hex32(0x089D9ACC),
                    "original_target": hex32(0x089D9E34),
                    "wrapper_address": hex32(0x082D96C0),
                    "wrapper_source": "patches/app-mfd-bootstrap-wrappers.s",
                    "wrapper_contract": [
                        "preserve the selector and call the original warning writer",
                        "return immediately for selector 0 on recognition failure",
                        "attempt the bounded descriptor load only for selector 3 after the normal recognition-success publications",
                    ],
                    "task_context": (
                        "USB Manager already performs filesystem scans in this insertion "
                        "path. It stages a validated inactive slot. File I/O remains outside "
                        "the 20 ms HDLMFD worker, which alone activates pending generations "
                        "between descriptor-processing iterations."
                    ),
                },
                "sequence": [
                    "preserve the stock USB Manager warning publication",
                    "attempt only after the recognition-success selector and require status 2 with media type 8 or 9",
                    "open /x/V36MFD/mfd-parameters.app.bin with flags 0 and mode 0",
                    "read through EOF into the 709-byte sentinel buffer and always close the descriptor",
                    "validate magic, format, sizes, counts, reserved fields, target APP hash, and CRC-32",
                    "reread recognition status and media type and reject unless both remain eligible",
                    "require the candidate CAN ID set to equal the active registered ID set",
                    "write the validated inactive slot and commit pending_generation last",
                    "activate pending_generation only at an HDLMFD worker iteration boundary",
                ],
                "failure_policy": [
                    "absence or an unavailable slot preserves the compiled default table",
                    "status 1 or 0x10 rejects the pending generation and closes any open file",
                    "missing, oversized, short, malformed, or CRC-failing input is rejected whole",
                    "a removal or status change during the read rejects the pending generation",
                    "retry begins only after a fresh canonical-ready observation or explicit reload command",
                    "an in-session CAN ID set change is rejected because no manager-registration release path is verified",
                    "a second candidate waits while one pending generation still requires MFD worker activation",
                ],
                "publication": {
                    "storage_model": (
                        "two complete slots with pending generation committed last by the "
                        "USB loader and active generation changed only by the MFD worker"
                    ),
                    "fixed_runtime_layout": {
                        "base_address": hex32(0x0ECCD510),
                        "end_address_exclusive": hex32(0x0ECCE510),
                        "descriptor_slot_addresses": [
                            hex32(0x0ECCD610),
                            hex32(0x0ECCD8D8),
                        ],
                        "descriptor_slot_size_bytes": 712,
                        "evidence": "refs/app-mfd-ram-layout-evidence.json",
                        "reservation_fixture_sha256": (
                            "7eeba586335c402d6969698a77292cc346a5ba21c0963d01a981476bed630f40"
                        ),
                    },
                    "reader_rule": (
                        "The MFD worker completes its current iteration, adopts one pending "
                        "generation, and then uses that active slot for the next iteration."
                    ),
                    "writer_rule": (
                        "USB Manager writes only the inactive slot and does not stage another "
                        "candidate until the prior pending generation is activated."
                    ),
                    "hot_reload_scope": (
                        "Extraction geometry, scaling, validity, timeout, policy, and target "
                        "changes may reload when the unique CAN ID set is unchanged."
                    ),
                    "changed_id_scope": (
                        "A different CAN ID set requires a fresh registration lifecycle or a "
                        "future verified release operation; it is not an in-session swap."
                    ),
                },
                "retry_triggers": [
                    "a new transition from non-ready to canonical ready",
                    "an explicit reload request consumed in loader-capable task context",
                ],
                "execution_boundary": (
                    "The file ABI, zero-result EOF behavior, code placement, hook literal, "
                    "register and return preservation, replacement bytes, and no-op fixture "
                    "output hash are exact. The selected stage-0 bytes and fixed RAM layout "
                    "are assigned by separate hash-bound verifiers. Persistent stage 1, the "
                    "executable MFDP loader, explicit reload command transport, and target "
                    "execution tests remain unassigned."
                ),
            },
        },
        "normal_package_source_selection": {
            "state_address": hex32(0x0A6825EC),
            "initializer_address": hex32(0x082D1CC4),
            "getter_address": hex32(0x082D1D80),
            "setter_address": hex32(0x082D1D94),
            "classifier_address": hex32(0x082D2458),
            "classifier_recognized_devices": [1, 6],
            "classifier_rejects_object_5": True,
            "probe_rejected_device": 7,
            "observed_transition_devices": observed_devices,
            "object_5_selected_by_reviewed_transitions": False,
            "usb_data_volume_slot": 3,
            "stock_pld_usb_object": None,
            "stock_usb_full_package_available": False,
            "transitions": transitions,
            "structural_boundary": (
                "PLD object 5 resolves legacy CF DataVol slot 1, while the native USB manager "
                "resolves USB DataVol slot 3. The stock PLD object map has no USB entry, its "
                "normal source classifier recognizes only objects 1 and 6, and every reviewed "
                "direct transition selects 1, 6, or 7."
            ),
            "interpretation_limit": (
                "This excludes USB from the recovered stock PLD package path. A candidate patch "
                "could redirect object 5 from DataVol slot 1 to slot 3, but it would also need "
                "classifier acceptance and a controlled state transition before runtime use."
            ),
        },
        "candidate_pld_usb_adaptation": {
            "status": "design seam only; no binary patch emitted",
            "slot_redirection": {
                "address": hex32(0x082E2472),
                "current_instruction": "mov #1,r9",
                "current_word": "0xe901",
                "current_data_volume_slot": 1,
                "candidate_instruction": "mov #3,r9",
                "candidate_word": "0xe903",
                "candidate_data_volume_slot": 3,
            },
            "additional_required_changes": [
                "accept object 5 in the package-source classifier",
                "add a controlled state transition that selects object 5",
            ],
            "verification_boundary": (
                "The candidate has no output image, output hash, executable state-machine "
                "coverage, rollback proof, or hardware authorization."
            ),
        },
        "usb_named_boot_stage": {
            "early_dispatch_address": hex32(0x082D5D04),
            "handler_address": hex32(0x082D71B0),
            "compiled_loader_name": "PUD_PromUSBLoader",
            "entry_conditions": [
                {
                    "id": "boot_mode",
                    "getter_address": hex32(0x082C01C4),
                    "required_value": 1,
                    "source_register_address": hex32(0xB80F0022),
                },
                {
                    "id": "system_execution_mode",
                    "getter_address": hex32(0x082D63D8),
                    "required_value": 2,
                },
                {
                    "id": "runtime_predicate",
                    "handler_address": hex32(0x082BDE2C),
                    "required_value": 1,
                    "domain_meaning": (
                        "persistent SRAM system-block flag or backup region-0 word"
                    ),
                },
            ],
            "entry_condition_establishment": startup_gates,
            "boot_mode_decode": {
                "input_transform": "(~raw_16bit_word) & 0x38",
                "mapping": boot_modes,
            },
            "source_paths": [
                "/dev1/X2J/BOT/",
                "/dev1/X2J/SKIN/SPLASH/",
            ],
            "payload_loader_address": hex32(0x082D6B7E),
            "directory_scanner_address": hex32(0x082D6D04),
            "maximum_boot_payload_bytes": 0x00400000,
            "destination": "persistent FLASH",
            "staging_cleanup": (
                "After an opened BOOT staging directory is scanned, the routine calls deltree "
                "on that directory and only logs an UNDEL diagnostic if deletion fails."
            ),
            "strings": strings_by_category["boot_stage"],
            "classification": (
                "This is a startup-time BOOT and splash flash-programming stage that consumes "
                "a /dev1 staging tree. It does not load or execute APP.BIN."
            ),
            "interpretation_limit": (
                "The compiled loader name and one comparison message use USB terminology, while "
                "the opened source path is /dev1 and the payload log says HDD to FLASH. These "
                "facts do not establish direct file access to an external USB medium."
            ),
        },
        "development_transport_matrix": [
            {
                "id": "stock_dvd_full_package",
                "available_in_stock_app": True,
                "source_object": 6,
                "verified_scope": "full staged package including APP and component stages",
                "persistence": "persistent",
                "development_role": "release, recovery, and one-time bootstrap",
            },
            {
                "id": "legacy_cf_pldck",
                "available_in_stock_app": True,
                "source_object": 5,
                "data_volume_slot": 1,
                "verified_scope": "BOOT comparison only",
                "persistence": "none established",
                "development_role": "diagnosis only",
            },
            {
                "id": "stock_usb_data_volume",
                "available_in_stock_app": True,
                "source_object": None,
                "data_volume_slot": 3,
                "verified_scope": (
                    "USB mass-storage mount, /x namespace, stock file probe, and map-update access"
                ),
                "persistence": "none established for APP",
                "development_role": "native input for a custom bootstrap",
            },
            {
                "id": "stock_usb_full_package",
                "available_in_stock_app": False,
                "source_object": None,
                "data_volume_slot": 3,
                "verified_scope": "no PLD object mapping, classifier case, or reviewed transition",
                "persistence": "not applicable",
                "development_role": "unavailable without an APP patch",
            },
            {
                "id": "patched_pld_usb_candidate",
                "available_in_stock_app": False,
                "source_object": 5,
                "data_volume_slot": 3,
                "verified_scope": (
                    "candidate slot redirection plus classifier and state-entry changes"
                ),
                "persistence": "persistent full-package installer",
                "development_role": "experimental transport after complete verification",
            },
            {
                "id": "usb_named_boot_staging",
                "available_in_stock_app": True,
                "source_path": "/dev1/X2J/BOT/",
                "verified_scope": "staged BOOT and splash programming, not APP loading",
                "persistence": "persistent FLASH write with staging cleanup",
                "development_role": "not suitable for incremental APP development",
            },
            {
                "id": "native_nonpersistent_app_reload",
                "available_in_stock_app": False,
                "source_object": None,
                "verified_scope": "no recovered stock path",
                "persistence": "none",
                "development_role": "requires a custom bootstrap transport",
            },
        ],
        "development_conclusion": (
            "The recovered stock program updater has no USB source even though the native USB "
            "stack exposes DataVol slot 3 and logical root /x. A stock marker probe already checks "
            "/x/UsbDebugStart.ivanaX and switches to a separately verified USB CDC diagnostic "
            "console. That session suppresses normal /x recognition and exits through reboot, so "
            "it is not a same-session file reload channel. A PLD experiment would have to redirect "
            "legacy object 5 from slot 1 to slot 3, accept object 5 in the source classifier, and "
            "enter a controlled update state. Fast iteration uses a one-time DVD-installed stage "
            "0 that validates /x/MFD1 in fixed RAM. Persistent stage 1 then owns replaceable "
            "development code and atomically reloads /x/V36MFD/mfd-parameters.app.bin generations."
        ),
        "verified_literals": literals,
    }


def analyze_update_path(app_path: Path, manifest_path: Path) -> dict[str, Any]:
    if app_path.name != "APP.BIN" or app_path.parent.name != "APP":
        raise AppImageError("APP path must end with X2J/APP/APP.BIN")
    family_root = app_path.parent.parent
    if family_root.name != "X2J":
        raise AppImageError("APP path must belong to the X2J family directory")

    installed_data: dict[str, bytes] = {}
    installed_records: list[dict[str, Any]] = []
    for spec in INSTALLED_FILES:
        data, record = verify_file_identity(
            family_root / spec.relative_to_family,
            manifest_path,
            spec.logical_path,
        )
        installed_data[spec.logical_path] = data
        installed_records.append(record)

    app_data = installed_data[DEFAULT_MANIFEST_PATH]
    mapping = AddressMap(0x08002000, len(app_data))
    app_version = app_data[APP_VERSION_OFFSET : APP_VERSION_OFFSET + VERSION_SIZE]
    lang_version = installed_data["X2J/LANG/LANGVER.DAT"]
    try:
        app_version_text = app_version.decode("ascii")
        lang_version_text = lang_version.decode("ascii")
    except UnicodeDecodeError as error:
        raise AppImageError("APP or LANG version is not ASCII") from error

    if app_version_text != "00000.**":
        raise AppImageError(
            f"unexpected APP language pattern at {hex_offset(APP_VERSION_OFFSET)}"
        )
    if lang_version_text != "00000.23":
        raise AppImageError("unexpected installed LANGVER.DAT value")

    app_backup_equal = (
        installed_data["X2J/APP/APP.BIN"] == installed_data["X2J/APP/APP.BAK"]
    )
    dsp_backup_equal = (
        installed_data["X2J/DSP/DSP.BIN"] == installed_data["X2J/DSP/DSP.BAK"]
    )
    if not app_backup_equal or not dsp_backup_equal:
        raise AppImageError("installed active and backup code files are not byte-identical")

    strings = [verify_string(app_data, mapping, spec) for spec in STRING_SPECS]
    strings_by_category: dict[str, list[dict[str, Any]]] = {}
    for record in strings:
        strings_by_category.setdefault(record["category"], []).append(record)

    tasks = [verify_task(app_data, mapping, spec) for spec in TASKS]
    regions = [verify_region(app_data, mapping, spec) for spec in REGIONS]
    package_metadata = verify_package_metadata_contract(app_data, mapping)
    app_release = verify_app_release_contract(
        app_data,
        mapping,
        strings_by_category["app_release"],
    )
    program_disc = verify_program_disc_contract(
        app_data,
        mapping,
        strings_by_category["program_disc"],
    )
    loading_mode = verify_loading_mode_contract(
        app_data,
        mapping,
        strings_by_category,
    )
    staged_update = verify_staged_update_contract(
        app_data,
        mapping,
        strings_by_category,
    )
    pld_component_sequence = verify_pld_component_sequence_contract(app_data, mapping)
    pld_peripheral = verify_pld_peripheral_contract(
        app_data,
        mapping,
        strings_by_category,
    )
    dedicated_peripheral_update = verify_dedicated_peripheral_update_contract(
        app_data,
        mapping,
        strings_by_category,
    )
    operator_program_load = verify_operator_program_load_contract(
        app_data,
        mapping,
        strings_by_category["loading_recovery"],
    )
    restart = verify_restart_contract(app_data, mapping, strings_by_category)
    transport = verify_transport_contract(app_data, mapping, strings_by_category)

    return {
        "schema_version": SCHEMA_VERSION,
        "input": installed_records[0],
        "mapping": {
            "byte_order": "little-endian",
            "base_address": hex32(mapping.base_address),
            "address_to_offset": "file_offset = address - base_address",
        },
        "installed_update_set": {
            "files": installed_records,
            "active_backup_relations": {
                "app_bin_equals_app_bak": app_backup_equal,
                "dsp_bin_equals_dsp_bak": dsp_backup_equal,
            },
        },
        "update_tasks": tasks,
        "package_probe": {
            "family": "X2J",
            "required_paths": [
                ZZATTRIB_PATH,
                APP_PACKAGE_PATH,
            ],
            "known_root": "/ZZPROG",
            "strings": strings_by_category["package_probe"],
            "diagnostic_media_strings": strings_by_category["diagnostic_media"],
            "boundary": (
                "DVD and legacy CF are named by the pldck comparison diagnostic. "
                "The DataVol map identifies them as slots 0 and 1, while native USB is slot 3. "
                "The diagnostic strings do not establish normal-loader acceptance."
            ),
        },
        "package_metadata_contract": package_metadata,
        "app_release_contract": app_release,
        "program_disc_contract": program_disc,
        "loading_mode_contract": loading_mode,
        "staged_update_contract": staged_update,
        "pld_component_sequence_contract": pld_component_sequence,
        "pld_peripheral_contract": pld_peripheral,
        "dedicated_peripheral_update_contract": dedicated_peripheral_update,
        "operator_program_load_contract": operator_program_load,
        "restart_contract": restart,
        "transport_contract": transport,
        "update_state_machine": {
            "language_stage_dispatch": verify_language_stage_pointer(app_data, mapping),
            "states": strings_by_category["state"],
            "staging_names": strings_by_category["staging_name"],
            "journal": strings_by_category["journal"],
            "loading_modes": strings_by_category["loading_mode"],
            "boundary": (
                "The staged-update contract recovers the exact successful APP, DSP, and XTP "
                "file sequence and the component-level journal schema. The PLD component "
                "contract recovers the exact main, FLASH, and NAVI sequences for modes 0 through "
                "5, including mandatory APP and skippable DSP/XTP source handling. The restart "
                "contract recovers the mode-1 completion-media owner and final APP transfer. The "
                "operator contract binds the stock DVD path to SYS_Load mode 1 and PLD mode 0. "
                "European BOT evidence recovers early APP selection and the common restart vector. "
                "The owned APP transfer to physical BOT offset 0x30 is exact, while target X2J "
                "BOT behavior at that offset remains unresolved."
            ),
        },
        "language_compatibility": {
            "app_pattern": {
                "file_offset": hex_offset(APP_VERSION_OFFSET),
                "value": app_version_text,
            },
            "installed_langver": {
                "path": "X2J/LANG/LANGVER.DAT",
                "value": lang_version_text,
            },
            "compatible": language_versions_compatible(app_version, lang_version),
            "algorithm": (
                "Compare exactly 8 positions. An asterisk in the installed APP pattern accepts "
                "any byte at that position; every other byte must match LANGVER.DAT exactly."
            ),
            "diagnostic_strings": strings_by_category["language"],
            "boundary": (
                "A matching LANGVER value passes this narrow check only. It does not establish "
                "regional APP, DSP, configuration, resource, or hardware compatibility."
            ),
        },
        "checksum_contract": {
            "algorithm": (
                "Accumulate little-endian 32-bit words with end-around carry over a descriptor-selected "
                "region excluding its final word. The final stored word is accepted when ordinary "
                "32-bit addition with that accumulated sum equals zero."
            ),
            "complete_file_observations": {
                "APP.BIN": trailing_checksum_observation(installed_data["X2J/APP/APP.BIN"]),
                "DSP.BIN": trailing_checksum_observation(installed_data["X2J/DSP/DSP.BIN"]),
            },
            "boundary": (
                "Both complete installed files satisfy this checksum contract. This is consistent with "
                "whole-file coverage but does not recover the component descriptors or their selected "
                "offsets and lengths."
            ),
        },
        "verified_regions": regions,
        "safety_boundary": [
            "No update package was executed.",
            "No optical or removable medium was written.",
            "No source image, physical disk, head unit, configuration, or vehicle was modified.",
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact X2J/APP/APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the installed update-set identities",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = analyze_update_path(args.app, args.manifest)
        if args.output:
            write_report(args.output, report)
        else:
            json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
    except AppImageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

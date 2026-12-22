"""Constants, regions, and callback tables for MFD Nismo control verification."""

from __future__ import annotations

from dataclasses import dataclass

SCHEMA_VERSION = 1
CODE_SCAN_END_ADDRESS = 0x09800000

NISMO_FLAG_ADDRESS = 0x0A171C44
LAPLOG_SWITCH_ADDRESS = 0x0A171C40
STATE_READY_FLAG_ADDRESS = 0x0A170CE8
NISMO_GETTER_ADDRESS = 0x091E915C
NISMO_SETTER_ADDRESS = 0x091E9170
LAPLOG_GETTER_ADDRESS = 0x091E9148
LAPLOG_SETTER_ADDRESS = 0x091E9134
SAVE_REQUEST_ADDRESS = 0x091E6FD4
RESTORE_STATE_ADDRESS = 0x091E7040

NISMO_SHEET_IDENTIFIER_ADDRESS = 0x09990D0C
NISMO_SHEET_HANDLER_SLOT = 0x09990D28
NISMO_SHEET_HANDLER_ADDRESS = 0x091EF5D0
FOOTER_MENU_BUTTON_GLOBAL = 0x09990E4C
NISMO_BUTTON_GLOBAL = 0x09990EDC
FOOTER_MENU_GLOBAL = 0x09990EF0
MULTI_METER_SHEET_GLOBAL = 0x09990EF4
FOOTER_MENU_SHEET_GLOBAL = 0x09990F24
NISMO_SHEET_GLOBAL = 0x09990F3C


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class CallbackSpec:
    object_global: int
    event: int
    handler: int


@dataclass(frozen=True)
class PcLoadSpec:
    instruction_address: int
    register: int
    expected_literal_address: int
    expected_value: int
    description: str


REGIONS = (
    RegionSpec(
        "mfd_p1_2_special_event_dispatch",
        0x091E127C,
        116,
        "e1227a86dec4e26589f9c0d1447a2b14c1535e534a71e69c61396c2f4a6b5ee4",
    ),
    RegionSpec(
        "special_function_scene_gate",
        0x091E3864,
        68,
        "23b960b35744e72c1a622820e9d7e6edee277a1bcdb3b54f665c79b411da3c3b",
    ),
    RegionSpec(
        "nismo_runtime_object_handler",
        0x091E22C4,
        178,
        "b54f3d370bcdb6d8509d269bf35acabe1c0bfff245894fdfda38c006d725e303",
    ),
    RegionSpec(
        "nismo_ui_render",
        0x091EF374,
        128,
        "c0a840595c5d73a2923c869c3bea7356a096181ddd82b2331b44863bbd617af2",
    ),
    RegionSpec(
        "nismo_toggle_handler",
        0x091EF430,
        186,
        "6b053478d4847bfaa194a3ec6af3f388933ddedd3d3722a35cb869ebc458a0de",
    ),
    RegionSpec(
        "nismo_save_request",
        SAVE_REQUEST_ADDRESS,
        80,
        "82270e7cabab19c820eb641e70bfdb1768779cee9d383eb87bab98fb09a7e2dd",
    ),
    RegionSpec(
        "nismo_state_restore",
        RESTORE_STATE_ADDRESS,
        134,
        "6cf711478122ef09cd949024e42d1d3f0988052d6ea890e6a788bc117320f283",
    ),
    RegionSpec(
        "nismo_and_laplog_state_accessors",
        LAPLOG_SETTER_ADDRESS,
        80,
        "5b6c310f9b07692810173a04654b8df8365b7e3c88dcf1fe73864d3d601e5ea2",
    ),
    RegionSpec(
        "laplog_status_render",
        0x091EF11C,
        166,
        "61a968ecaf6239b0a03e253be8691d8e75710f6d4088b036fa833ccc9269bc38",
    ),
    RegionSpec(
        "laplog_toggle_handler",
        0x091EF20C,
        106,
        "38c14b379adc4fd9b4c5ad88507f43a14e5cd84762f44f564bd1d2be894e6282",
    ),
    RegionSpec(
        "laplog_answer_handler",
        0x091EF2D0,
        124,
        "2ca8d2be40d4e2fefeed2a1c50a7ecc7910e032316441fbfb66ea1cad915ccf1",
    ),
    RegionSpec(
        "nismo_answer_handler",
        0x091EF570,
        70,
        "212dd5d17214a479384e7ca9d0b304cc8e86a2049a28e89f11232c3785078d4b",
    ),
    RegionSpec(
        "nismo_sheet_handler",
        NISMO_SHEET_HANDLER_ADDRESS,
        152,
        "d0aff0c5ba0a636616dd0641d189b156b63cdb51e2402a770ecc6d8efe78ac34",
    ),
    RegionSpec(
        "nismo_callback_table",
        0x09F01330,
        72,
        "4ac35c7761f566726dea45bd065f7bd9bfcb65f004d7fd2848ea06eac8a93099",
    ),
    RegionSpec(
        "laplog_callback_table",
        0x09F01220,
        36,
        "9a83714888ee93ebbf52ee2e838a9cf16504dcf365cd13003fadf5e385fe01d8",
    ),
    RegionSpec(
        "nismo_runtime_callback_table",
        0x09EFC824,
        36,
        "c9d3c65329b3b1d2f9295872552bea8ff51c81dc75c8a76d341986bc29cbdc61",
    ),
    RegionSpec(
        "hmi_laplog_state_assembly",
        0x091E5328,
        32,
        "4c10632b8314b0d096e532bd207f55fad6e4ac16f76e9a813a54c996727dcee8",
    ),
    RegionSpec(
        "laplog_message_decision",
        0x091E6AF4,
        62,
        "9987447cb0a4d35c11d1dfe60c56897d5db6182b0860a67049f103b18dd1017f",
    ),
)

NISMO_CALLBACKS = (
    CallbackSpec(NISMO_SHEET_GLOBAL, 0x00000004, 0x091EF374),
    CallbackSpec(NISMO_SHEET_GLOBAL, 0x80000003, 0x091E8144),
    CallbackSpec(NISMO_BUTTON_GLOBAL, 0x00000001, 0x091EF430),
    CallbackSpec(NISMO_BUTTON_GLOBAL, 0x00000004, 0x091EF430),
    CallbackSpec(NISMO_BUTTON_GLOBAL, 0x00400000, 0x091EF430),
    CallbackSpec(NISMO_BUTTON_GLOBAL, 0x00800000, 0x091EF430),
)

LAPLOG_CALLBACKS = (
    CallbackSpec(FOOTER_MENU_SHEET_GLOBAL, 0x00000004, 0x091EF11C),
    CallbackSpec(FOOTER_MENU_SHEET_GLOBAL, 0x80000003, 0x091E8144),
    CallbackSpec(FOOTER_MENU_GLOBAL, 0x00000080, 0x091EF20C),
)

NISMO_RUNTIME_CALLBACKS = (
    CallbackSpec(FOOTER_MENU_BUTTON_GLOBAL, 0x00000004, 0x091E22C4),
    CallbackSpec(FOOTER_MENU_BUTTON_GLOBAL, 0x00000400, 0x091E22C4),
    CallbackSpec(FOOTER_MENU_BUTTON_GLOBAL, 0x00008000, 0x091E22C4),
)

RESOURCE_GLOBAL_VALUES = {
    FOOTER_MENU_BUTTON_GLOBAL: 0x0170271E,
    NISMO_BUTTON_GLOBAL: 0x01702742,
    FOOTER_MENU_GLOBAL: 0x01902715,
    MULTI_METER_SHEET_GLOBAL: 0x01A02711,
    FOOTER_MENU_SHEET_GLOBAL: 0x01A0271D,
    NISMO_SHEET_GLOBAL: 0x01A02723,
}

RESOURCE_GLOBAL_NAMES = {
    FOOTER_MENU_BUTTON_GLOBAL: "MFD_ID_BUTTON_FOOTER_MENU_BTN",
    NISMO_BUTTON_GLOBAL: "MFD_ID_BUTTON_MFD_NISMO_BUTTON1",
    FOOTER_MENU_GLOBAL: "MFD_ID_MENU_FOOTER_MENU",
    MULTI_METER_SHEET_GLOBAL: "MFD_ID_SHEET_MULTI_METER",
    FOOTER_MENU_SHEET_GLOBAL: "MFD_ID_SHEET_MULTI_METER_FOOTER_MENU",
    NISMO_SHEET_GLOBAL: "MFD_ID_SHEET_MFD_NISMO_MODE",
}

EXPECTED_PC_LOADS = {
    NISMO_GETTER_ADDRESS: (
        0x091E22F8,
        0x091E6FEA,
        0x091EF3A6,
        0x091EF472,
    ),
    NISMO_SETTER_ADDRESS: (
        0x091E7096,
        0x091EF47C,
    ),
    LAPLOG_GETTER_ADDRESS: (
        0x091E5334,
        0x091E6AF4,
        0x091E6FF6,
        0x091EF180,
        0x091EF230,
        0x091EF24A,
    ),
    LAPLOG_SETTER_ADDRESS: (
        0x091E70A2,
        0x091E70AC,
        0x091EF23A,
        0x091EF244,
        0x091EF488,
        0x091EF4BC,
    ),
    NISMO_FLAG_ADDRESS: (
        0x091E9160,
        0x091E9176,
    ),
    LAPLOG_SWITCH_ADDRESS: (
        0x091E9138,
        0x091E914C,
    ),
}

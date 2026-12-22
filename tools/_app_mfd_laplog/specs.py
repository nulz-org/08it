"""Constants, region hashes, messages, and catalogs for MFD laplog verification."""

from __future__ import annotations

from dataclasses import dataclass

SCHEMA_VERSION = 1

MESSAGE_SENDER_ADDRESS = 0x091E84D4
HMI_EVENT_HANDLER_ADDRESS = 0x091E68AC
ANSWER_DISPATCHER_ADDRESS = 0x091E38DC
HDLMFD_DISPATCH_TABLE_ADDRESS = 0x09F03A88
LAP_START_HANDLER_ADDRESS = 0x09212670
LAPLOG_INITIALIZER_ADDRESS = 0x0921078C
CURRENT_STATUS_ENCODER_ADDRESS = 0x0920EE48
HMI_STATUS_REDUCER_ADDRESS = 0x091E6E38
LAPLOG_SWITCH_GETTER_ADDRESS = 0x091E9148
NISMO_GETTER_ADDRESS = 0x091E915C

FOOTER_MENU_BUTTON_GLOBAL = 0x09990E4C
FOOTER_MENU_GLOBAL = 0x09990EF0
MULTI_METER_SHEET_GLOBAL = 0x09990EF4
FOOTER_MENU_SHEET_GLOBAL = 0x09990F24
NISMO_SHEET_GLOBAL = 0x09990F3C
NISMO_BUTTON_GLOBAL = 0x09990EDC

ACTIVITY_SETTER_ADDRESS = 0x08A993AC
AUTO_SLEEP_SETTER_ADDRESS = 0x08A9D01C


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class MessageSpec:
    request_id: int
    name: str
    handler: int
    answer_code: int
    diagnostic_address: int
    diagnostic: str


@dataclass(frozen=True)
class CatalogSpec:
    name: str
    identifier_start: int
    id_table: int
    id_prefix: int
    identifiers: tuple[str, ...]


@dataclass(frozen=True)
class PcLoadSpec:
    instruction_address: int
    register: int
    expected_literal_address: int
    expected_value: int
    description: str


REGIONS = (
    RegionSpec(
        "hmi_lap_and_travel_event_handler",
        HMI_EVENT_HANDLER_ADDRESS,
        786,
        "461107a06e237ba258b67ba39bc54d143385a5bb46da9e652137f665d9000552",
    ),
    RegionSpec(
        "hmi_to_hdlmfd_message_sender",
        MESSAGE_SENDER_ADDRESS,
        106,
        "632dbc087ba6ddfafa910001a11ad6b7b82f1a0be6ef9f4d6e3a554017515c36",
    ),
    RegionSpec(
        "hmi_answer_dispatcher",
        ANSWER_DISPATCHER_ADDRESS,
        2156,
        "c68cc77479086a141130b23de21efc28d795d30d7ea22ab63ae9868d47f047a6",
    ),
    RegionSpec(
        "lap_and_travel_task_dispatch_records",
        HDLMFD_DISPATCH_TABLE_ADDRESS,
        48,
        "a0c7543698dcd91d03555e3341aead962dc847ffa40a735d5feaca875a961fcc",
    ),
    RegionSpec(
        "lap_start_request_handler",
        LAP_START_HANDLER_ADDRESS,
        512,
        "4bfa5c216a61f4ba708079b36a92647a25632c7aa02006ab65296b3b2eae6f26",
    ),
    RegionSpec(
        "detailed_laplog_initializer",
        LAPLOG_INITIALIZER_ADDRESS,
        94,
        "e6bec7d9b312195c391ad62f6aaad408b970e3d8f72528c4d11c7d9cc0d5dbb2",
    ),
    RegionSpec(
        "current_status_encoder",
        CURRENT_STATUS_ENCODER_ADDRESS,
        372,
        "75bc71f8bfa89b23935a5ba926ef84d0976d0b348f3b696931f0c318df1e33c5",
    ),
    RegionSpec(
        "hmi_lap_start_status_reducer",
        HMI_STATUS_REDUCER_ADDRESS,
        90,
        "ea740aba79b09d0848c4c5ff8b48f17506c2a5cbdc964f8e1f1ac6e45eef666c",
    ),
    RegionSpec(
        "hmi_laplog_state_assembly",
        0x091E5328,
        32,
        "4c10632b8314b0d096e532bd207f55fad6e4ac16f76e9a813a54c996727dcee8",
    ),
    RegionSpec(
        "nismo_footer_runtime_handler",
        0x091E22C4,
        178,
        "b54f3d370bcdb6d8509d269bf35acabe1c0bfff245894fdfda38c006d725e303",
    ),
    RegionSpec(
        "footer_menu_sheet_initializer",
        0x091EF120,
        162,
        "118d16d7791298b7b32cf5867b33811a5c4b296db39279ca3b53bf6033574183",
    ),
    RegionSpec(
        "laplog_switch_toggle",
        0x091EF210,
        102,
        "6698f6102859057917d8db85d714fe943772a687a3cced5c06789ffa452ae47e",
    ),
    RegionSpec(
        "control_activity_setter",
        ACTIVITY_SETTER_ADDRESS,
        130,
        "6dd0ee3e5b07a85b9799c05b093a4dd880850c89aa7c54acd4a000e26040cc40",
    ),
    RegionSpec(
        "control_auto_sleep_setter",
        AUTO_SLEEP_SETTER_ADDRESS,
        80,
        "9c960f992abc3f09dd43278cf6e3725cbbb55cc0c8d793805192415dc6fe1771",
    ),
    RegionSpec(
        "control_property_copy_sequence",
        0x08A959D4,
        70,
        "a2d635f9ddcfec62e0c6e313b8b37a7509c3a3d9cb402a92e2e64aad2ae4d279",
    ),
    RegionSpec(
        "mfd_file_descriptor_records",
        0x09F0CD20,
        148,
        "ccf7b96d7a1dadc4ca13735e6eeae24ecc179356f1d48153be20b332e8ccedc1",
    ),
    RegionSpec(
        "laplog_text_serializer",
        0x09219F68,
        412,
        "ff1944072a0918de98642fcf33d30ef9aa19385d3bbddb2b182dc9af4a92c5ac",
    ),
)

MESSAGES = (
    MessageSpec(
        0x1195,
        "LAP_START",
        0x09212670,
        0x00530001,
        0x09EFD730,
        "MSG_TYPE_HDLMFD_LAP_START_ANS ERROR!! \tCode = %d\n",
    ),
    MessageSpec(
        0x1196,
        "LAP_MARK",
        0x092128E0,
        0x00530002,
        0x09EFD764,
        "MSG_TYPE_HDLMFD_LAP_MARK_ANS ERROR!! \tCode = %d\n",
    ),
    MessageSpec(
        0x1197,
        "LAP_STOP",
        0x09212C2C,
        0x00530003,
        0x09EFD798,
        "MSG_TYPE_HDLMFD_LAP_STOP_ANS ERROR!! \tCode = %d\n",
    ),
    MessageSpec(
        0x1198,
        "TRAVEL_START",
        0x0921320C,
        0x00530004,
        0x09EFD7CC,
        "MSG_TYPE_HDLMFD_TRAVEL_START_ANS ERROR!! \tCode = %d\n",
    ),
    MessageSpec(
        0x1199,
        "TRAVEL_MARK",
        0x092133E4,
        0x00530005,
        0x09EFD804,
        "MSG_TYPE_HDLMFD_TRAVEL_MARK_ANS ERROR!! \tCode = %d\n",
    ),
    MessageSpec(
        0x119A,
        "TRAVEL_STOP",
        0x092137F8,
        0x00530006,
        0x09EFD838,
        "MSG_TYPE_HDLMFD_TRAVEL_STOP_ANS ERROR!! \tCode = %d\n",
    ),
)

BUTTON_IDENTIFIERS = (
    "MFD_ID_BUTTON_HEADER_BTN1",
    "MFD_ID_BUTTON_HEADER_BTN2",
    "MFD_ID_BUTTON_HEADER_BTN3",
    "MFD_ID_BUTTON_HEADER_BTN4",
    "MFD_ID_BUTTON_HEADER_BTN5",
    "MFD_ID_BUTTON_HEADER_BTN6",
    "MFD_ID_BUTTON_HEADER_BTN7",
    "MFD_ID_BUTTON_HEADER_BTN8",
    "MFD_ID_BUTTON_HEADER_BTN9",
    "MFD_ID_BUTTON_HEADER_BTN10",
    "MFD_ID_BUTTON_HEADER_BTN11",
    "MFD_ID_BUTTON_FOOTER_PREV_BTN",
    "MFD_ID_BUTTON_FOOTER_NEXT_BTN",
    "MFD_ID_BUTTON_FOOTER_MENU_BTN",
    "MFD_ID_BUTTON_METER_FORE0",
    "MFD_ID_BUTTON_METER_FORE1",
    "MFD_ID_BUTTON_METER_FORE2",
    "MFD_ID_BUTTON_METER_FORE3",
    "MFD_ID_BUTTON_METER_FORE4",
    "MFD_ID_BUTTON_METER_FORE5",
    "MFD_ID_BUTTON_METER_FORE6",
    "MFD_ID_BUTTON_SCROLL_UP_BTN",
    "MFD_ID_BUTTON_SCROLL_DOWN_BTN",
    "MFD_ID_BUTTON_MFD_SELFCHK_NEXTBUTTON",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON1",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON2",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON3",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON4",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON5",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON6",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON7",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON8",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON9",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON10",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON11",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON12",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON13",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON14",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON15",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON16",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON17",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON18",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON19",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON20",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON21",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON22",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON23",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON24",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON25",
    "MFD_ID_BUTTON_MFD_NISMO_BUTTON1",
)

MENU_IDENTIFIERS = (
    "MFD_ID_MENU_SELECT_MENU",
    "MFD_ID_MENU_STANDARD_5LINE",
    "MFD_ID_MENU_LOGMENU",
    "MFD_ID_MENU_LOGFILE",
    "MFD_ID_MENU_FOOTER_MENU",
)

SHEET_IDENTIFIERS = (
    "MFD_ID_SHEET_MULTI_METER",
    "MFD_ID_SHEET_MULTI_METER_HEADER",
    "MFD_ID_SHEET_MULTI_METER_FOOTER",
    "MFD_ID_SHEET_MULTI_METER_PALETTE",
    "MFD_ID_SHEET_MULTI_METER_DIALOG",
    "MFD_ID_SHEET_FULLSCREEN_CTRL",
    "MFD_ID_SHEET_HEADER_MULTIFUNCTION_TOP",
    "MFD_ID_SHEET_HEADER_MULTIFUNCTION",
    "MFD_ID_SHEET_MULTI_METER_MENU",
    "MFD_ID_SHEET_LOG_MENU",
    "MFD_ID_SHEET_LOG_FILE",
    "MFD_ID_SHEET_LOG_DETAIL",
    "MFD_ID_SHEET_MULTI_METER_FOOTER_MENU",
    "MFD_ID_SHEET_MFD_SELFCHK1",
    "MFD_ID_SHEET_HEADER_MFD_SELFCHK",
    "MFD_ID_SHEET_MFD_SELFCHK2",
    "MFD_ID_SHEET_MFD_SELFCHK3",
    "MFD_ID_SHEET_MFD_SELFCHK4",
    "MFD_ID_SHEET_MFD_NISMO_MODE",
)

CATALOGS = (
    CatalogSpec(
        "button",
        0x0998F1F9,
        0x09990E18,
        0x01702700,
        BUTTON_IDENTIFIERS,
    ),
    CatalogSpec(
        "menu",
        0x099901EC,
        0x09990EE0,
        0x01902700,
        MENU_IDENTIFIERS,
    ),
    CatalogSpec(
        "sheet",
        0x09990AFE,
        0x09990EF4,
        0x01A02700,
        SHEET_IDENTIFIERS,
    ),
)

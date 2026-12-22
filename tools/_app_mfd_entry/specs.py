"""Constants, region hashes, resource tables, and matrices for MFD entry verification."""

from __future__ import annotations

from dataclasses import dataclass

SCHEMA_VERSION = 2

FUNCTION_EVENT = 0x105C
CONSOLE_EVENT_HELPER = 0x091E0FA8
MAIN_UI_DISPATCHER = 0x08A8D5A8
MAIN_MFD_SELECTOR = 0x08A8DCEC
MFD_SHEET_RESOLVER = 0x08C1648C
MFD_SHEET_GLOBAL = 0x09990EF4
MFD_SHEET_RESOURCE_ID = 0x01A02711
MFD_MODULE_ID = 0x35

GTR_NON_HEV_PREDICATE = 0x08A841F0
GTR_ELIGIBILITY_FLAG = 0x0A01CADC
INFO_FILTER = 0x08EE489C
INFO_KIND_DISPATCHER = 0x08EE3E10
INFO_KIND7_SHEET_GLOBAL = 0x099D5B58
INFO_KIND7_RESOURCE_ID = 0x01A011D3
RESOURCE_OPEN = 0x08AAAF8C


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class ResourceSpec:
    identifier: str
    string_address: int
    global_address: int
    resource_id: int


@dataclass(frozen=True)
class ConsoleEventSpec:
    parameter: int
    name: str
    case_address: int
    event_load_address: int
    event_literal_address: int
    event: int


REGIONS = (
    RegionSpec(
        "console_event_switch",
        0x091E127E,
        114,
        "d2bd5781fde5f441ed2d5a66318c0aefa15976c7a5ef4601a8cd609c447e19d5",
    ),
    RegionSpec(
        "console_event_message_builder",
        CONSOLE_EVENT_HELPER,
        108,
        "788fdd41f1b8435c814221f458b53b7c7b8c924e6f7861692d9796113e47a222",
    ),
    RegionSpec(
        "main_dispatcher_kind_switch",
        MAIN_UI_DISPATCHER,
        76,
        "73f81450877fb85058c2627f28e6b6dd7fb3b73473f96dd09deaf79470fba6eb",
    ),
    RegionSpec(
        "main_dispatcher_function_event_branch",
        0x08A8D760,
        50,
        "75daab1fe63a87843bfa53cbabb08aecb40f6c22ec03bf9a83544d88a44aa037",
    ),
    RegionSpec(
        "main_mfd_sheet_selector",
        MAIN_MFD_SELECTOR,
        208,
        "8e4c2e71c5bbed55c514e5213941e8ed00dac10b4d80056e9dc7e6d894822d97",
    ),
    RegionSpec(
        "navigation_override_selector",
        0x090C740C,
        84,
        "02a2fafbd37a6df112949eecd9080803609151f1b94ffd7399a07bfb550abc9a",
    ),
    RegionSpec(
        "hmi_function_event_sender",
        0x091EC3DC,
        436,
        "62f479474d6091cc80b8489cfb7b511cc3d89886a71bc0be62b6947cee5811ce",
    ),
    RegionSpec(
        "main_dispatcher_kind5_table",
        0x08A8E68E,
        662,
        "58912ce20ea0e3ddfcd6dbbd6fb74396e3557517bc6eacb9468def97fe6b7195",
    ),
    RegionSpec(
        "info_filter_call_sites",
        0x08EE45A0,
        216,
        "1be08f32f187c87fe7f0195469ffb2c05084a04f6c67086a457b153749208ac8",
    ),
    RegionSpec(
        "info_kind_dispatcher",
        INFO_KIND_DISPATCHER,
        452,
        "f766027f40fecf905b765621da43100ebfac6f76d60d76befdbb1adf19eca190",
    ),
    RegionSpec(
        "info_kind7_filter",
        0x08EE4946,
        26,
        "e25f4caedba396490b408ea16cbec7dda882988c518a32b3082d8349db400067",
    ),
    RegionSpec(
        "info_resource_callbacks",
        0x09F44FE0,
        96,
        "c887ef0fe00ca01dfefa61c9a07462e3d9b435bcbaafffed45dd92f733fdab90",
    ),
    RegionSpec(
        "gt_text_input_selector",
        0x08B01FBC,
        362,
        "e0df869d1beab8c9f5a65b5ecded261f74552638670b9273f9d9bfd496674d42",
    ),
    RegionSpec(
        "gt_route_selector",
        0x08B02184,
        388,
        "32735defe18dc44d9e6bba9d6a47540276098d3778d9ed6f4f6315028be4a214",
    ),
    RegionSpec(
        "gt_text_mapping_selector",
        0x08B02308,
        820,
        "9f806ef9b5757906c4c17189f00973c3b8386d3ca49b404e0e91c1cdb62b4a64",
    ),
    RegionSpec(
        "gt_mapping_tables",
        0x098F0848,
        396,
        "35efd4974270fb28ef4e275ce237373b8bc5db208e7f3e0eb98d1333ab76931f",
    ),
)

CONSOLE_EVENTS = (
    ConsoleEventSpec(0, "FUNCTION", 0x091E1294, 0x091E1296, 0x091E1406, 0x105C),
    ConsoleEventSpec(1, "STARTSTOP", 0x091E12A0, 0x091E12A2, 0x091E1408, 0x10A8),
    ConsoleEventSpec(2, "MARKER", 0x091E12AC, 0x091E12AE, 0x091E140A, 0x10A6),
    ConsoleEventSpec(3, "SELFCHK", 0x091E12B8, 0x091E12BA, 0x091E140C, 0x1122),
    ConsoleEventSpec(4, "FUNCTIONCHK", 0x091E12C4, 0x091E12C6, 0x091E140E, 0x1134),
    ConsoleEventSpec(5, "PRE1", 0x091E12D0, 0x091E12D2, 0x091E1410, 0x1007),
    ConsoleEventSpec(6, "SFUNCTIONNSM", 0x091E12DC, 0x091E12DE, 0x091E1412, 0x1137),
)

GT_TEXT_INPUT_RESOURCES = (
    ResourceSpec("SMNU_ID_BUTTON_INPUT", 0x099BEA4D, 0x099D4D1C, 0x01700FC3),
    ResourceSpec("SMNU_ID_BUTTON_DELETE", 0x099BEA62, 0x099D4D20, 0x01700FC4),
    ResourceSpec("SMNU_ID_BUTTON_CONVERT", 0x099BEA78, 0x099D4D24, 0x01700FC5),
    ResourceSpec(
        "SMNU_ID_BUTTON_KEYBOARD_TYPE",
        0x099BEA8F,
        0x099D4D28,
        0x01700FC6,
    ),
    ResourceSpec(
        "SMNU_ID_BUTTON_AND_SEARCH",
        0x099BEAAC,
        0x099D4D2C,
        0x01700FC7,
    ),
)

NON_GT_TEXT_INPUT_RESOURCES = (
    ResourceSpec("SMNU_ID_BUTTON_SEARCH", 0x099BEAC6, 0x099D4D30, 0x01700FC8),
    ResourceSpec(
        "SMNU_BUTTON_INPUT_GENRE_NAME",
        0x099BEADC,
        0x099D4D34,
        0x01700FC9,
    ),
    ResourceSpec("SMNU_ID_BUTTON_NUM_INPUT", 0x099BEAF9, 0x099D4D38, 0x01700FCA),
    ResourceSpec(
        "SMNU_ID_BUTTON_NUM_INPUT_COMMON_BTN",
        0x099BEB12,
        0x099D4D3C,
        0x01700FCB,
    ),
)

ROUTE_RESOURCES = (
    ResourceSpec(
        "RES_ID_BUTTON_FOOTER_ROUTE_REFERENCE_RESULT_IN",
        0x099BFE6D,
        0x099D4F5C,
        0x01800FA7,
    ),
    ResourceSpec(
        "RES_ID_BUTTON_FOOTER_ROUTE_REFERENCE_RESULT_OUT",
        0x099BFE9C,
        0x099D4F60,
        0x01800FA8,
    ),
    ResourceSpec(
        "RES_ID_BUTTON_TWO_OR_MORE_ROUTE_SELECTION_SCROLL_UP",
        0x099BFECC,
        0x099D4F64,
        0x01800FA9,
    ),
)

NAVI_ECO_TAIL_RESOURCES = (
    ResourceSpec("COM_ID_SHEET_ALWAYS_DISP", 0x099D250E, 0x099D5AF8, 0x01A011BB),
    ResourceSpec(
        "NAVI_ID_SHEET_SETTING_ECO_MENU",
        0x099D2527,
        0x099D5AFC,
        0x01A011BC,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_SETTING_ECOPEDAL_MENU",
        0x099D2546,
        0x099D5B00,
        0x01A011BD,
    ),
    ResourceSpec("NAVI_ID_SHEET_EMS_UTILITY", 0x099D256A, 0x099D5B04, 0x01A011BE),
    ResourceSpec(
        "NAVI_ID_SHEET_EMS_BASE_TEMPLATE",
        0x099D2584,
        0x099D5B08,
        0x01A011BF,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_INFO",
        0x099D25A4,
        0x099D5B0C,
        0x01A011C0,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_HISTORY_PLATE",
        0x099D25C0,
        0x099D5B10,
        0x01A011C1,
    ),
    ResourceSpec("NAVI_ID_SHEET_ECOSCORE", 0x099D25E5, 0x099D5B14, 0x01A011C2),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_HISTORY",
        0x099D25FC,
        0x099D5B18,
        0x01A011C3,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_HEADER_ECOSCORE_HISTORY",
        0x099D261B,
        0x099D5B1C,
        0x01A011C4,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_INFO_FULL",
        0x099D2641,
        0x099D5B20,
        0x01A011C5,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_HEADER_ECOSCORE_INFO_FULL",
        0x099D2662,
        0x099D5B24,
        0x01A011C6,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_INFO_FULL_PLATE",
        0x099D268A,
        0x099D5B28,
        0x01A011C7,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_FULL",
        0x099D26B1,
        0x099D5B2C,
        0x01A011C8,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ARS_BASE_TEMPLATE",
        0x099D26CD,
        0x099D5B30,
        0x01A011C9,
    ),
    ResourceSpec("NAVI_ID_SHEET_ARS_HEADER", 0x099D26ED, 0x099D5B34, 0x01A011CA),
    ResourceSpec(
        "NAVI_ID_SHEET_ARS_DIRECTION",
        0x099D2706,
        0x099D5B38,
        0x01A011CB,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ARS_SCALEBAR",
        0x099D2722,
        0x099D5B3C,
        0x01A011CC,
    ),
    ResourceSpec("NAVI_ID_SHEET_ARS_INFO", 0x099D273D, 0x099D5B40, 0x01A011CD),
)

NON_GT_MAPPING = (
    (-1, -1, 2, 3, 1, -1, -1, -1, 1, -1, -1),
    (0, 2, 3, -1, -1, -1, -1, -1, 2, 0, -1),
    (-1, -1, -1, -1, 3, 1, 0, -1, 3, 1, -1),
    (2, -1, -1, -1, -1, -1, 1, 0, -1, 2, -1),
)

GT_MAPPING = (
    (-1, -1, 2, 3, 1, -1, -1, -1, 1, -1, -1),
    (0, 2, 3, 4, -1, -1, -1, -1, 2, 0, -1),
    (-1, -1, -1, -1, 3, 1, 0, -1, 3, 1, -1),
    (2, -1, -1, -1, 4, -1, 1, 0, 4, 2, -1),
    (3, -1, -1, -1, -1, -1, -1, 1, -1, 3, -1),
)

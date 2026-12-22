"""Constants and specification tables for APP.BIN console and MFD evidence."""

from __future__ import annotations

from dataclasses import dataclass

SCHEMA_VERSION = 5
ABSENT_ASCII = ("xncnf",)
CALL_TARGET_ARGUMENT_LOCATIONS = (
    "r4",
    "r5",
    "r6",
    "r7",
    "stack+0x00",
    "stack+0x04",
    "stack+0x08",
    "stack+0x0c",
    "stack+0x10",
    "stack+0x14",
)


@dataclass(frozen=True)
class StringSpec:
    identifier: str
    text: str
    expected_offsets: tuple[int, ...]


@dataclass(frozen=True)
class CommandSpec:
    name: str
    name_offset: int
    entry_offset: int
    handler_address: int


@dataclass(frozen=True)
class CommandTableSpec:
    start_offset: int
    command_count: int
    terminator_name: str
    table_sha256: str


@dataclass(frozen=True)
class VehicleLabelTraceSpec:
    comparison_load_offset: int
    equal_branch_offset: int
    equal_target_offset: int
    label_load_offset: int
    value: int
    label: str


@dataclass(frozen=True)
class TokenSpec:
    token: str
    expected_offsets: tuple[int, ...]


@dataclass(frozen=True)
class CodeRegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class LiteralSpec:
    identifier: str
    file_offset: int
    value: int


STRING_SPECS = (
    StringSpec("console_prompt_plain", "xanavi>", (0x01620068,)),
    StringSpec("console_prompt_after_newline", "\nxanavi>", (0x016C87F0,)),
    StringSpec("sys_command_group", "SYS Config table dbg.", (0x0161E90C,)),
    StringSpec("sys_read_help", "  1 = SYS_CNF_read\n", (0x016233B8,)),
    StringSpec("sys_table_read_help", "  2 = SYS_CNF_tblRead\n", (0x01623478,)),
    StringSpec("sys_all_read_help", "  3 = SYS_CNF_allRead\n", (0x01623530,)),
    StringSpec(
        "sys_auto_select_read_help",
        "  4 = SYS_CNF_autoSelRead\n",
        (0x016235D4,),
    ),
    StringSpec(
        "sys_auto_select_table_read_help",
        "  5 = SYS_CNF_autoSelTblRead\n",
        (0x01623690,),
    ),
    StringSpec(
        "sys_auto_select_all_read_help",
        "  6 = SYS_CNF_autoSelAllRead\n",
        (0x0162375C,),
    ),
    StringSpec("sys_write_with_copy_help", "  7 = SYS_CNF_write\n", (0x01623808,)),
    StringSpec("sys_all_write_help", "  8 = SYS_CNF_allWrite\n", (0x0162390C,)),
    StringSpec("sys_normal_write_help", "  9 = SYS_CNF_write\n", (0x016239C8,)),
    StringSpec(
        "factory_configuration_heading",
        "\nFACTORY CONFIGURATION TABLE DATA\n",
        (0x016C67E8,),
    ),
    StringSpec(
        "vehicle_type_format",
        "Vehicle type = 0x%04X (",
        (0x016C6980,),
    ),
    StringSpec("murano_vehicle_label", "P42D,E42D", (0x016C69E4,)),
    StringSpec("d52e_vehicle_label", "D52E", (0x016C6A04,)),
    StringSpec(
        "vehicle_type_reader_error",
        "##### root_getVehicleType SYS_CNF_autoSelRead ReadError #####\n",
        (0x013A4594,),
    ),
    StringSpec("mfd_task_name", "HDLMFD_Task", (0x013A4B74,)),
    StringSpec("mfd_file_name", "HDLMFD_File", (0x013A4B80,)),
    StringSpec(
        "mfd_source_file",
        "/SI/08/X2J9/SOFT/APP0044/HMI/MFD/SRC/mnu_mfd_com.c",
        (0x01EFBBAC,),
    ),
    StringSpec("mfd_multi_meter_sheet", "MFD_ID_SHEET_MULTI_METER", (0x0198EAFE,)),
    StringSpec("mfd_self_check_sheet", "MFD_ID_SHEET_MFD_SELFCHK1", (0x0198EC84,)),
    StringSpec("mfd_nismo_sheet", "MFD_ID_SHEET_MFD_NISMO_MODE", (0x0198ED0C,)),
    StringSpec(
        "usb_debug_marker_name",
        "UsbDebugStart.ivanaX",
        (0x01856A80,),
    ),
    StringSpec(
        "usb_debug_start_banner",
        "***** USB Debug Console START *****\n",
        (0x018566B4,),
    ),
    StringSpec(
        "usb_function_driver_name",
        "Custom Chip USB function driver",
        (0x01F81D8C,),
    ),
    StringSpec("usb_cdc_event_task", "tCdcEvtChk", (0x016C45EC,)),
    StringSpec("usb_cdc_signal_task", "tCdcSigWatch", (0x016C45F8,)),
    StringSpec("usb_tty_path", "/tyCo/usb", (0x016C4608,)),
    StringSpec(
        "usb_console_ready_banner",
        "\n\n###Start USB Debug Console !!###\n",
        (0x016C4614,),
    ),
    StringSpec(
        "usb_reboot_command_help",
        " --- [CMD] usbrb ---\n",
        (0x016C450C,),
    ),
    StringSpec("usb_reboot_map_help", "  0: Reboot(MapRenew)\n", (0x016C4524,)),
    StringSpec(
        "usb_reboot_beatjam_help",
        "  1: Reboot(BeatJam)\n",
        (0x016C453C,),
    ),
    StringSpec(
        "usb_debug_command_help",
        "  2: Start of USB Debug\n",
        (0x016C4554,),
    ),
    StringSpec(
        "call_result_format",
        "\nvalue = %d, = 0x%x\n",
        (0x0161F3E0,),
    ),
    StringSpec(
        "fcopy_boot_stub_message",
        "no support.[for boot]\n",
        (0x01627DE8,),
    ),
    StringSpec("memory_write_input_format", "%x%1s", (0x013A32F0,)),
    StringSpec(
        "memory_write_byte_prompt",
        "%08x:  %02x-",
        (0x013A32C0, 0x01F5BB6C),
    ),
    StringSpec(
        "memory_write_halfword_prompt",
        "%08x:  %04x-",
        (0x013A32D0, 0x01F5BB7C),
    ),
    StringSpec(
        "memory_write_word_prompt",
        "%08x:  %08x-",
        (0x013A32E0, 0x01F5BBB0),
    ),
    StringSpec(
        "memory_display_row_prefix",
        "%08x:  ",
        (0x013A32FC, 0x01F5BBC0),
    ),
    StringSpec(
        "memory_display_row_transition",
        "  *%16s*\n%08x:  ",
        (0x013A3310, 0x01F5BBD4),
    ),
    StringSpec(
        "memory_display_row_suffix",
        "  *%16s*\n",
        (0x013A333C, 0x01F5BC0C),
    ),
)

MFD_METRIC_SPECS = (
    TokenSpec("HMI_MFD_ID_INVISIBLE", (0x01EF9C2D,)),
    TokenSpec("HMI_MFD_ID_NONE", (0x01EF9C69,)),
    TokenSpec("HMI_MFD_ID_EG_COOLANT_TEMP", (0x01EF94D4, 0x01EF9CA5)),
    TokenSpec("HMI_MFD_ID_EG_OIL_TEMP", (0x01EF950C, 0x01EF9CE1)),
    TokenSpec("HMI_MFD_ID_EG_OIL_PRESSURE", (0x01EF9544, 0x01EF9D1D)),
    TokenSpec("HMI_MFD_ID_TM_OIL_PRESSURE", (0x01EF957C, 0x01EF9D59)),
    TokenSpec("HMI_MFD_ID_TM_OIL_TEMP", (0x01EF95B4, 0x01EF9D95)),
    TokenSpec("HMI_MFD_ID_BOOST_PRESSURE", (0x01EF95EC, 0x01EF9DD1)),
    TokenSpec("HMI_MFD_ID_VEHICLE_SPEED", (0x01EF9624, 0x01EF9E0D)),
    TokenSpec("HMI_MFD_ID_AP_OSF_GAUGE", (0x01EF965C, 0x01EF9E49)),
    TokenSpec(
        "HMI_MFD_ID_TORQUE_DISTRIBUTION_RATIO",
        (0x01EF9694, 0x01EF9E85),
    ),
    TokenSpec("HMI_MFD_ID_FUEL_REMAINDER", (0x01EF96CC, 0x01EF9F39)),
    TokenSpec("HMI_MFD_ID_FUEL_DISTANCE_TO_EMPTY", (0x01EF9704,)),
    TokenSpec("HMI_MFD_ID_FUEL_CONSUMPTION", (0x01EF973C, 0x01EF9F75)),
    TokenSpec("HMI_MFD_ID_FUEL_EFFICIENCY", (0x01EF9774, 0x01EF9FB1)),
    TokenSpec(
        "HMI_MFD_ID_VEHICLE_GRAVITY_ABSOLUTE",
        (0x01EF97AC, 0x01EF9EC1),
    ),
    TokenSpec(
        "HMI_MFD_ID_VEHICLE_GRAVITY_ACCEL",
        (0x01EF97E4, 0x01EF9EFD),
    ),
    TokenSpec("HMI_MFD_ID_VEHICLE_GRAVITY_BRAKE", (0x01EF981C,)),
    TokenSpec("HMI_MFD_ID_VEHICLE_GRAVITY_LATERAL", (0x01EF9854,)),
    TokenSpec("HMI_MFD_ID_GEAR_POSITION", (0x01EF988C, 0x01EF9FED)),
    TokenSpec("HMI_MFD_ID_STEERING_ANGLE", (0x01EF98C4, 0x01EFA029)),
    TokenSpec("HMI_MFD_ID_BRAKE_FLUID_PRESSURE", (0x01EF98FC,)),
    TokenSpec("HMI_MFD_ID_SMART_GRAPH", (0x01EF9934,)),
    TokenSpec("HMI_MFD_ID_GPS_CLOCK", (0x01EF996C,)),
    TokenSpec("HMI_MFD_ID_CIRCUIT_MODE", (0x01EFA065,)),
)

MFD_CAN_GETTER_SPECS = (
    TokenSpec("VcanInfoGet_TrqCtrl_RN1", (0x01F0435C, 0x01F04394)),
    TokenSpec("VcanInfoGet_METMSG1", (0x01F04484, 0x01F044B8)),
    TokenSpec("VcanInfoGet_BscInfo1", (0x01F04554, 0x01F04588)),
    TokenSpec("VcanInfoGet_VclDynam02", (0x01F0465C, 0x01F04690)),
    TokenSpec("VcanInfoGet_BscInfo2", (0x01F04784, 0x01F047B8)),
    TokenSpec("VcanInfoGet_ECM_GenStat", (0x01F0485C, 0x01F04894)),
    TokenSpec("VcanInfoGet_ECM_to_ITM", (0x01F049AC, 0x01F049E0)),
    TokenSpec("VcanInfoGet_METER_MFData1", (0x01F04AA4, 0x01F04ADC)),
    TokenSpec("VcanInfoGet_LWSOUT", (0x01F04C34, 0x01F04C64)),
    TokenSpec(
        "VcanInfoGet_CLST_MFFastData1",
        (0x01F04D80, 0x01F04DBC),
    ),
    TokenSpec("VcanInfoGet_Brake_GenData", (0x01F04F44, 0x01F04F7C)),
    TokenSpec("VcanInfoGet_CLST_GenStat", (0x01F05044, 0x01F0507C)),
)
MFD_CAN_CONTEXT_SUFFIXES = (
    " ERROR[HDLMFD_VCANINFO_ELSE]",
    " ERROR[HDLMFD_VCANINFO_LOSS]",
)

COMMAND_SPECS = (
    CommandSpec("sys", 0x01F4E960, 0x01F4E248, 0x082C0100),
    CommandSpec("usbrb", 0x01F4E8A4, 0x01F4E350, 0x084EF8C0),
    CommandSpec("xrcnf", 0x01F4E768, 0x01F4E500, 0x084F7EA8),
    CommandSpec("mfd", 0x01F4E6E8, 0x01F4E580, 0x091E1028),
    CommandSpec("mgrvcan", 0x01F4E694, 0x01F4E5E0, 0x0831FC18),
    CommandSpec("candiag", 0x01F4E69C, 0x01F4E5D8, 0x08326410),
    CommandSpec("mgrcan", 0x01F4E6A4, 0x01F4E5D0, 0x08B3EF14),
)

COMMAND_TABLE_SPEC = CommandTableSpec(
    start_offset=0x01F4DE48,
    command_count=254,
    terminator_name="btm",
    table_sha256="d9ecc788014256e1adb45ff53babd7c66586282b768e93c9b4c0a69a4816fb30",
)

CONSOLE_COMMAND_CODE_REGIONS = (
    CodeRegionSpec(
        "numeric_argument_parser",
        0x082C1D68,
        258,
        "1fd8f177e792ee42200e6e64bf30094585a8161e890417b2ca2e31d5d4d76877",
    ),
    CodeRegionSpec(
        "command_lookup",
        0x082C1E7C,
        134,
        "8afc5b2e5b08bbc6a9090e27b6cdc62f7e5054dca6248447ed8ec25bc3c5cc13",
    ),
    CodeRegionSpec(
        "twelve_argument_dispatch",
        0x082C1F14,
        62,
        "a922bc74d4669e847e7b712c1b503925050b41098b4a150d7a5f537cbf350f20",
    ),
    CodeRegionSpec(
        "command_line_parser",
        0x082C1F52,
        346,
        "8a5b5d819caeb97d5261dd5605c6d3872844dab2d6fdc3b933471c6f5421327d",
    ),
    CodeRegionSpec(
        "interactive_console_loop",
        0x082C2100,
        200,
        "4dd3cee9a2a13b4ee01019f2900ebc5104bfc445c451972e018d7e930a8380b5",
    ),
    CodeRegionSpec(
        "arbitrary_call_handler",
        0x082BFDE8,
        76,
        "1b3b0680df6fbe70a41fec984ecfbf4187aabd5aeb2ee14767f62a6af8303858",
    ),
    CodeRegionSpec(
        "interactive_memory_write_handler",
        0x0820C5CC,
        346,
        "fab2797d4a9a2bc86cfc2aa648ee68878ba7edc536a71628d2d9d33f9a9b06d8",
    ),
    CodeRegionSpec(
        "memory_display_handler",
        0x0820C75C,
        470,
        "c6140894d1bd9a0f22a6b3a5266fd9c412b0843a2109a11637cb46ebae13c585",
    ),
    CodeRegionSpec(
        "fcopy_boot_stub",
        0x082D492C,
        24,
        "2b8d739a6bd6da722604a013a666d859f7b59e1e566a3809b306ade6b828130d",
    ),
)

USB_CONSOLE_CODE_REGIONS = (
    CodeRegionSpec(
        "usb_function_driver_init",
        0x084ECE70,
        350,
        "2d61f98006fa33307b8b06235630acb7355623bf1b014c0d626f96d4553fceab",
    ),
    CodeRegionSpec(
        "usb_debug_start",
        0x084EF81C,
        124,
        "f6e585b5e30931f747245febc8fd98a33067ea9953dd9978bba682e9e9f142c9",
    ),
    CodeRegionSpec(
        "usbrb_handler",
        0x084EF8C0,
        174,
        "1519aa64a43ffac938707403583471ecfb03447b1306f7b90d34154f79f65bc6",
    ),
    CodeRegionSpec(
        "cdc_signal_watch",
        0x084F04F4,
        114,
        "1c994e2e144f5b4b896408d0c623fd0716e18ab3e009e7d6eb3f8d33c1144459",
    ),
    CodeRegionSpec(
        "cdc_event_check",
        0x084F0584,
        172,
        "3273e51aac0a2983dd57b72a01b134c820c5d02974cd21c3af20d1b1e8e8292a",
    ),
    CodeRegionSpec(
        "cdc_task_start",
        0x084F065C,
        164,
        "cda28bba38e4872dc30b302c1d11213b5ed527435b8144b15fe2fa906d852409",
    ),
    CodeRegionSpec(
        "console_descriptor_redirect",
        0x084F0778,
        168,
        "965cffc4a2cd481a4f0ab0b03819d397fc5cc8c1cd4644f78707f9bfd3d98469",
    ),
    CodeRegionSpec(
        "usb_tty_attach",
        0x084F0864,
        152,
        "9d090f7e9fa87d054bcb798b4da4432ad9af9ca070512cd8e44137386ea2e75d",
    ),
    CodeRegionSpec(
        "system_reboot_adapter",
        0x082CAEB0,
        56,
        "c1c642a1be0e267e0976c2a30711882b4093011d575fec9a4dab8994e7cef5bc",
    ),
    CodeRegionSpec(
        "global_standard_descriptor_setter",
        0x093400A0,
        24,
        "b50a3973259436e260e6587c70d47918954dd7e0c2960a3a6ddd800974801b76",
    ),
    CodeRegionSpec(
        "usb_manager_insert_handler",
        0x089D9920,
        360,
        "fe944bb1d5f35b6554bb1f1354a5a91d1141ad84ba92a92d6f1a7e55214d4309",
    ),
    CodeRegionSpec(
        "console_mode_shift_handler",
        0x0914D390,
        404,
        "b51fdee9f68ff1394bac7a338c19c6d7dc3ed68a3ab1db792c9e61998e9a4434",
    ),
)

USB_CONSOLE_LITERALS = (
    LiteralSpec("debug_state", 0x004ED898, 0x09F83E40),
    LiteralSpec("usb_function_driver_init", 0x004ED8A4, 0x084ECE70),
    LiteralSpec("cdc_task_start", 0x004ED8B0, 0x084F065C),
    LiteralSpec("cdc_event_task_entry", 0x004EE714, 0x084F0584),
    LiteralSpec("cdc_event_task_name", 0x004EE71C, 0x096C65EC),
    LiteralSpec("cdc_signal_task_entry", 0x004EE724, 0x084F04F4),
    LiteralSpec("cdc_signal_task_name", 0x004EE728, 0x096C65F8),
    LiteralSpec("usb_tty_attach", 0x004EE730, 0x084F0864),
    LiteralSpec("usb_tty_path", 0x004EE908, 0x096C6608),
    LiteralSpec("tty_driver_install", 0x004EE90C, 0x09349700),
    LiteralSpec("file_open", 0x004EE910, 0x0933F560),
    LiteralSpec("console_ready_banner", 0x004EE924, 0x096C6614),
    LiteralSpec("console_descriptor_redirect", 0x004EE92C, 0x084F0778),
    LiteralSpec("global_standard_descriptor_setter", 0x004EE824, 0x093400A0),
    LiteralSpec("log_descriptor_setter", 0x004EE830, 0x09341360),
    LiteralSpec("usbrb_restart_adapter", 0x004ED978, 0x082CAEB0),
    LiteralSpec("usbrb_debug_start", 0x004ED988, 0x084EF81C),
    LiteralSpec("system_reboot_request", 0x002C8EEC, 0x082BE0E4),
    LiteralSpec("marker_probe", 0x009D7A98, 0x089DA0A8),
    LiteralSpec("marker_debug_start", 0x009D7AA0, 0x084EF81C),
    LiteralSpec("marker_semaphore_create", 0x009D7AA4, 0x082097D8),
    LiteralSpec("marker_semaphore_wait", 0x009D7AA8, 0x082098B8),
    LiteralSpec("console_mode_debug_start", 0x0114B564, 0x084EF81C),
)

USB_DEBUG_STATE_ADDRESS = 0x09F83E40
USB_DEBUG_STATE_POINTER_OFFSETS = (0x004ED898,)
USB_CDC_TERMINATION_LITERAL_OFFSETS = (0x004EE566, 0x004EE630)
USB_CDC_TERMINATION_EVENT = 0x00FF

VEHICLE_4244_TRACE = VehicleLabelTraceSpec(
    comparison_load_offset=0x004F646E,
    equal_branch_offset=0x004F6476,
    equal_target_offset=0x004F662E,
    label_load_offset=0x004F6630,
    value=0x4244,
    label="P42D,E42D",
)

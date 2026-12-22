"""BOT loader verification constants and SH-4 opcode markers."""

from __future__ import annotations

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
    (
        "sram_system_block_signature_string",
        (0x0001CDBC, 0x0001D338),
        (0x001124D0, 0x001125D0),
    ),
    (
        "sram_system_block_base_alias",
        (0x0001CDB8, 0x0001D330),
        (0x13C5C64C, 0x13C5C66C),
    ),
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
BOT_BOOT_MODE_COMMAND_TEXT = "test bit normal set & Send[SYS_STA_RUN_NORMAL] -> Prog\n"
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

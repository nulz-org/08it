"""PLD path selectors, peripheral specs, and mode sequences."""

from __future__ import annotations

from .specs import (
    LiteralSpec,
    PldModeSequenceSpec,
    PldPathSelectorSpec,
    PldPeripheralComponentSpec,
    U32TableSpec,
)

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

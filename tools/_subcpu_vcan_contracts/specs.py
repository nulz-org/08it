"""Constants, anchors, and protocol/MMIO metadata for V-CAN Sub-CPU contracts."""

from __future__ import annotations

from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = ROOT / "defs" / "firmware-images.toml"
PLATFORM_EVIDENCE_PATH = ROOT / "refs" / "app-platform-contracts-evidence.json"
DEFAULT_OUT = ROOT / "refs" / "subcpu-vcan-contracts-evidence.json"

OWNED_APP_ID = "x2j-app-x2j92044"
SUBCPU_IMAGE_ID = "x2e-subcpu-vcan-v19"

APP_BASE = 0x08002000
SUBCPU_SEG0_FILE_OFF = 0x70
SUBCPU_SEG0_SIZE = 0xF000
SUBCPU_BASE = 0x00011000
SUBCPU_CODE_END = 0x000159E4

SUBCPU_ANCHORS: dict[str, tuple[int, int, str]] = {
    "main_loop_wdt": (
        0x00011000,
        144,
        "4102e5771c328a13ab2c8ab59ff94cf0d99cc36bcfad4eb49c2186134363fb34",
    ),
    "isr_table_install": (
        0x000110AC,
        108,
        "5a2ecfb63fa2cabc2c81b7c09524920f5b70c9633334f73370ecca4dffee159b",
    ),
    "timer_2ms_isr": (
        0x00011118,
        22,
        "a3f2767d7d25baa2ba6cd1abcc76412f7e7306f30a14ea154be3fe4bb2f212b5",
    ),
    "uarta0_init": (
        0x00011328,
        190,
        "e43d4ac78970fae6708605c318d3268e3b67cb5a8549b6d8622cf809d8fb52b0",
    ),
    "uarta0_tx_fsm": (
        0x000113E4,
        438,
        "1821e35d21af3bb94f08e01af6c1c81b7a8df391b9e58c03243f1c7c5a2c0ae4",
    ),
    "uarta0_rx_isr": (
        0x00011808,
        400,
        "3b20987182939c842ad173b3206a0cd0cd0a9489a334808975288d2a4822b38e",
    ),
    "cmd_dispatcher": (
        0x00011B80,
        1188,
        "f735a637c5e7a57da972c2191d36a8bc7fc9d9972fa1f2dc71bb533b0dc13ed0",
    ),
    "cmd_0x24_version_reply": (
        0x0001207C,
        92,
        "0ddc29affdb3591f3329c8a11130086d49a491d51f30af4c76706680186d3a45",
    ),
    "busoff_monitor": (
        0x000121D8,
        256,
        "0fcbd840770407cea9df3ebd244640e0a9576aeac714e918ec2be2ee58a10c1f",
    ),
    "diag_timeout_fsm": (
        0x00012386,
        238,
        "932de0d399a2621d181cab141edb5507eed060dcdb876adb761abb9e59e6dcfc",
    ),
    "diag_cmd_0x64_sender": (
        0x0001253C,
        92,
        "02fe981a1019641a83124733c8ada5b5dc93c0628d8d7a8a8bfb156aabf71425",
    ),
    "diag_query_0x64": (
        0x00012598,
        124,
        "130e00c27651b32fccca4bc5b0ac45913c435506f99833c52d97e4b7dcd2b9fd",
    ),
    "ram_tables_zero_init": (
        0x00012A1C,
        256,
        "91c70a460b6f6a150d3d778cc1348ef87ec69f33277414ebfacd988131d1af6c",
    ),
    "can_rx_tx_pump": (
        0x00012B44,
        634,
        "01962edbef59bfb7d07da05f21d543ac107d39081c3083a8fb81b6ba7e0e7f69",
    ),
    "can_rx_isr": (
        0x00013194,
        268,
        "effb2a5d3fa225f9539d3e069ae4d97afe003772ea3e5ef28b674af6289a9cac",
    ),
    "cmd_0x41_rx_register": (
        0x000133B4,
        838,
        "15b835712ad853d613dc057b7206c07f2bbaa85e746bee0f7c71752b29d96887",
    ),
    "afcan_rx_mb_alloc": (
        0x000136FC,
        252,
        "4400bf6ecd58686e84647c930103cb2b82bac3debb285c95471651300288b94c",
    ),
    "cmd_0x43_hvac_rx_reg": (
        0x00014794,
        832,
        "921745b9632f9886a5f5e82e322135a88d41e424b2e612a4521f98c9233224a4",
    ),
    "afcan_hw_init": (
        0x00015354,
        580,
        "3484745a93c0234c85b76a08922ea007ccbe0b4863bf11b10fecf88dee088c93",
    ),
    "afcan_hw_config_table": (
        0x000158C8,
        284,
        "fcf8aaf722f7128a92cebfd7fd180980bda3ba43441a9be754258bd351017bd8",
    ),
    "tail_version_block": (
        0x0001FFE0,
        32,
        "ffa1b73a7996b56e570aa750d63b14be316bf4bd6db735665f4f922a64c06376",
    ),
}

APP_ANCHORS: dict[str, tuple[int, int, str]] = {
    "gdic_scpu_uart_baud_pool": (
        0x08855FE0,
        216,
        "34eb84453c72f53448b2ea146386a396bed537b5308735bd9e41267a69bfa37c",
    ),
    "gdic_scpu_hvac_rx_reg": (
        0x088563F4,
        328,
        "57324139b0d92755001067d80c460886871123e1f0354a2e6d77c0da6ca4122a",
    ),
    "gdic_scpu_close": (
        0x08857018,
        380,
        "43c18407020ad218b0e8e0a181d0b43930d279c3eaea4785f9929dd99420fa94",
    ),
    "gdic_scpu_rx_selftest": (
        0x0885B342,
        102,
        "a55d0ccaee328f1880d4cc208c2303eab90e6ca5f3c23f6e218a8c7f5c5a6d8c",
    ),
    "gdic_scpu_rx_busoff": (
        0x0885B588,
        138,
        "f8c84062f0d45f20b066f7c668c21b6ee9a516eb0018a2917d01a734bf743fd1",
    ),
    "iom_ac_hvac_rx_wrapper": (
        0x083453F8,
        138,
        "048bc090b0c15005a3d1f55b47241b2e8b091bbd90090d2ae3769f87dab4b5c4",
    ),
    "iom_ac_all_connected": (
        0x08346DFC,
        232,
        "99bcc4f49532df00f35a7739219f31182ed72d164bb87a2bd5129dee8a445e0c",
    ),
    "iom_ac_hvac_tx_table": (
        0x09F786E4,
        100,
        "dc3553a160fb2f71a8303f355f4d8c66bb988744b58a1e0c885ed2a70c239b06",
    ),
    "iom_ac_hvac_rx_table": (
        0x09F78748,
        100,
        "3b9c933204673522450329566823671c34ba0a70bf68905444c63d9c3a51375c",
    ),
}

HOST_TO_SUBCPU_COMMANDS: list[dict[str, Any]] = [
    {
        "cmd": "0x23",
        "min_len": 1,
        "exact_len": 1,
        "handler_va": "0x00012dc0",
        "role": "Global connect/reset: clears all 32 AFCAN MBs and zeros rx_count=0, replies 0x24 version/date",
    },
    {
        "cmd": "0x25",
        "min_len": 1,
        "exact_len": 1,
        "handler_va": "0x00011b84",
        "role": "Handshake ACK: enables normal command acceptance (gp-0x7ddc = 1)",
    },
    {
        "cmd": "0x41",
        "min_len": 7,
        "exact_len": None,
        "handler_va": "0x000133b8",
        "role": "Register/update standard RX CAN ID (NoticeType 0x30/0x31/0x32, diag 0x30/0x31, transport_flag, cycle*100ms, id_u16_be, optional 8B mask); never frees MB",
    },
    {
        "cmd": "0x42",
        "min_len": 11,
        "exact_len": 11,
        "handler_va": "0x000120da",
        "role": "Echo/ACK only (no CAN MB allocation or removal)",
    },
    {
        "cmd": "0x43",
        "min_len": 6,
        "exact_len": None,
        "handler_va": "0x00014798",
        "role": "Register HVAC RX group (up to 5 CAN IDs, allocates shared MB0..MB30 via 0x00013700)",
    },
    {
        "cmd": "0x44",
        "min_len": 2,
        "exact_len": None,
        "handler_va": "0x00014ad6",
        "role": "Configure HVAC RX notice mode (0x30 every / 0x31 diff + 1000 ms holdoff); NOT an RX unregister command",
    },
    {
        "cmd": "0x51",
        "min_len": 5,
        "exact_len": None,
        "handler_va": "0x000139cc",
        "role": "One-shot CAN TX frame (uses single TX buffer MB31 at 0x03fec4e0)",
    },
    {
        "cmd": "0x52",
        "min_len": 6,
        "exact_len": None,
        "handler_va": "0x000140b4",
        "role": "Configure HVAC TX group (up to 5 IDs, 100 ms cycle)",
    },
    {
        "cmd": "0x53",
        "min_len": 2,
        "exact_len": None,
        "handler_va": "0x000142b4",
        "role": "Update HVAC TX payload bytes (12 ms / 89 ms debounce)",
    },
    {
        "cmd": "0x54",
        "min_len": 13,
        "exact_len": 13,
        "handler_va": "0x00013cf4",
        "role": "Periodic CAN TX register (up to 10 slots, cycle*100ms, or immediate if cycle==0)",
    },
    {
        "cmd": "0x55",
        "min_len": 12,
        "exact_len": 12,
        "handler_va": "0x00013f3c",
        "role": "Periodic CAN TX update or stop (mode '0' removes periodic TX slot, NOT RX)",
    },
    {
        "cmd": "0x61",
        "min_len": 2,
        "exact_len": 2,
        "handler_va": "0x00012e3e",
        "role": "Switch transport/IGN power mode flag (arms/disarms 1000 ms RX diag timers per slot transport_flag)",
    },
    {
        "cmd": "0x62",
        "min_len": 1,
        "exact_len": 1,
        "handler_va": "0x00013afa",
        "role": "Query CAN hardware self-test result (replies 0x62 + '1' OK / '0' fail)",
    },
    {
        "cmd": "0x63",
        "min_len": 1,
        "exact_len": 1,
        "handler_va": "0x00013abe",
        "role": "Query CAN Bus-Off status (replies 0x63 + '0' ON / '1' Bus-Off / '2' Confirmed Bus-Off)",
    },
    {
        "cmd": "0x64",
        "min_len": 3,
        "exact_len": 3,
        "handler_va": "0x0001259a",
        "role": "Query diagnostic status by 16-bit CAN ID (searches 50-slot diag pool, replies 0x64)",
    },
    {
        "cmd": "0x79",
        "min_len": 5,
        "exact_len": 5,
        "handler_va": "0x00012156",
        "role": "Enter Sub-CPU flash reprogramming mode (disables AFCAN0, jumps to bootloader via WDT reset)",
    },
]

SUBCPU_TO_HOST_COMMANDS: list[dict[str, Any]] = [
    {
        "cmd": "0x24",
        "producer_va": "0x0001207e",
        "format": "[0x24, 0x19, 0x07, 0xdc, 0x02, 0x15]",
        "role": "Connect reply: version 0x19 (25), build date 2012-02-21",
    },
    {
        "cmd": "0x51",
        "producer_va": "0x0001330a",
        "format": "[0x51, id_hi, id_lo]",
        "role": "TX completion ACK",
    },
    {
        "cmd": "0x62",
        "producer_va": "0x00013afa",
        "format": "[0x62, '0'|'1']",
        "role": "AFCAN0 register/RAM self-test status (APP handler 0x0885b342)",
    },
    {
        "cmd": "0x63",
        "producer_va": "0x00013abe",
        "format": "[0x63, '0'|'1'|'2']",
        "role": "Bus-Off state: 0x30 CANBus_ON, 0x31 CANBus_OFF, 0x32 Confirmed_Bus_Off after 2000 ms (APP handler 0x0885b588)",
    },
    {
        "cmd": "0x64",
        "producer_va": "0x0001253e",
        "format": "[0x64, id_hi, id_lo, code]",
        "role": "Diagnostic state: RX 0x33 OK / 0x34 1000ms loss / 0x35 2000ms loss; TX 0x30 OK / 0x31 1000ms / 0x32 2000ms (APP handler 0x0885b62c)",
    },
    {
        "cmd": "0x65",
        "producer_va": "0x0001308a",
        "format": "[0x65, id_hi, id_lo, data[0..dlc-1]]",
        "role": "Standard CAN RX frame delivery",
    },
    {
        "cmd": "0x67",
        "producer_va": "0x00014dd4",
        "format": "[0x67, rx_mask, 8B * hvac_cnt]",
        "role": "Bundled HVAC CAN RX delivery (APP handler 0x0885b80e)",
    },
    {
        "cmd": "0x79",
        "producer_va": "0x00012156",
        "format": "[0x79, 0x30, err]",
        "role": "Reprogramming mode error reply",
    },
]

MMIO_PERIPHERALS: dict[str, Any] = {
    "afcan0": [
        "0x03fec000",
        "0x03fec002",
        "0x03fec040",
        "0x03fec048",
        "0x03fec050",
        "0x03fec053",
        "0x03fec058",
        "0x03fec05a",
        "0x03fec05c",
        "0x03fec05e",
        "0x03fec100",
        "0x03fec101",
        "0x03fec102",
        "0x03fec4ee",
    ],
    "uarta0": [
        "0xfffffa00",
        "0xfffffa01",
        "0xfffffa02",
        "0xfffffa03",
        "0xfffffa04",
        "0xfffffa06",
        "0xfffffa07",
    ],
    "tmm0_timer": ["0xfffff690"],
    "wdt2_watchdog": ["0xfffff6d1"],
    "port3_alt_func": ["0xfffff446", "0xfffffc66"],
    "interrupt_controllers": [
        "0xfffff150",
        "0xfffff162",
        "0xfffff164",
        "0xfffff17e",
        "0xfffff180",
        "0xfffff182",
        "0xfffff184",
    ],
    "has_second_can_channel": False,
    "has_gpio_buttons_or_pkb_or_buzzer": False,
}

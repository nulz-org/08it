"""Verify USB CDC-ACM descriptors, production console strap gates, Input Value
table lifetime, and the PLD object-5 to USB slot-3 design seam on exact
X2J92044 APP.BIN and X2ED0001 BOT0001 images.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    read_u16,
    read_u32,
)
from tools.app_sh4_core_bot_contracts import (
    DEFAULT_APP_PATH,
    DEFAULT_BOT_PATH,
    EXPECTED_APP_SHA256,
    EXPECTED_APP_SIZE,
    EXPECTED_BOT_SHA256,
    EXPECTED_BOT_SIZE,
)

SCHEMA_VERSION = 1
DEFAULT_OUTPUT_PATH = Path("refs/app-usb-console-runtime-contracts-evidence.json")
APP_BASE_ADDRESS = 0x08002000

USB_CDC_FS_DEV_DESC_ADDR = 0x09F83E46
USB_CDC_HS_DEV_DESC_ADDR = 0x09F83E58
USB_CDC_CFG_DESC_ADDR = 0x09F83E6A
USB_CDC_IF0_DESC_ADDR = 0x09F83E74
USB_CDC_HEADER_DESC_ADDR = 0x09F83E80
USB_CDC_ACM_DESC_ADDR = 0x09F83E88
USB_CDC_UNION_DESC_ADDR = 0x09F83E8C
USB_CDC_CALL_MGMT_DESC_ADDR = 0x09F83E94
USB_CDC_EP_INT_ADDR = 0x09F83E9A
USB_CDC_IF1_DESC_ADDR = 0x09F83EA2
USB_CDC_EP_FS_OUT_ADDR = 0x09F83EAC
USB_CDC_EP_FS_IN_ADDR = 0x09F83EB4
USB_CDC_EP_HS_OUT_ADDR = 0x09F83EBC
USB_CDC_EP_HS_IN_ADDR = 0x09F83EC4
USB_CDC_DEV_QUAL_ADDR = 0x09F83F66
USB_CDC_OTHER_CFG_ADDR = 0x09F83F72
USB_CDC_STR0_ADDR = 0x09F83F84
USB_CDC_STR1_ADDR = 0x09F84084
USB_CDC_STR2_ADDR = 0x09F84184

HMI_SOURCE_TABLE_BASE = 0x0A1709E0
HMI_SOURCE_TABLE_SLOTS = 33
HMI_SOURCE_TABLE_ENTRY_BYTES = 12
HMI_SOURCE_TABLE_SIZE = HMI_SOURCE_TABLE_SLOTS * HMI_SOURCE_TABLE_ENTRY_BYTES
HMI_SOURCE_TABLE_END = HMI_SOURCE_TABLE_BASE + HMI_SOURCE_TABLE_SIZE

EXPECTED_USB_VID = 0x04A4
EXPECTED_USB_PID = 0x0083
EXPECTED_USB_MFG = "Hitachi, Ltd."
EXPECTED_USB_PRODUCT = "08IT Global Car Navigation System"

EXPECTED_CONSOLE_MODE_REFS = (0x084EF988, 0x089D9AA0, 0x0914D564)
EXPECTED_SHELL_GATE_REFS = (0x08004BBC, 0x082118E0, 0x085DFCA0)
EXPECTED_HMI_SRC_BASE_REFS = (
    0x091E464C,
    0x091E47E8,
    0x091E4A54,
    0x091E4C78,
    0x091E4EE4,
    0x091E5110,
    0x091E5364,
    0x091E5580,
    0x091E5700,
    0x091E5900,
)
EXPECTED_HMI_SRC_VAL0_REFS = (0x091E4680, 0x091E5124)
EXPECTED_SET_SOURCE_OVERRIDE_REFS = (0x091E157C,)


@dataclass(frozen=True)
class RegionSpec:
    name: str
    address: int
    size: int
    expected_sha256: str


APP_REGIONS: tuple[RegionSpec, ...] = (
    RegionSpec(
        "app_sys_hw_init",
        0x08003500,
        312,
        "8caabff124c64253f4190fcfe79da66ccd9f26057f62f771d7428ed7f9e43658",
    ),
    RegionSpec(
        "app_usr_app_init",
        0x08004AC0,
        210,
        "f2cd71e37483cadc39c3ea4373d83311cd62deac9f92e2dcf7d4f36fe4e9b6a6",
    ),
    RegionSpec(
        "app_sys_shell",
        0x082C2100,
        200,
        "4dd3cee9a2a13b4ee01019f2900ebc5104bfc445c451972e018d7e930a8380b5",
    ),
    RegionSpec(
        "app_sys_shell_dispatch",
        0x082C1F52,
        346,
        "8a5b5d819caeb97d5261dd5605c6d3872844dab2d6fdc3b933471c6f5421327d",
    ),
    RegionSpec(
        "app_cmd_sys",
        0x082C0100,
        100,
        "ce8f41f64d0e0043eb36a738c7abad150776273a18eef93b289b376df9d32d95",
    ),
    RegionSpec(
        "app_cmd_mfd",
        0x091E1028,
        2210,
        "1ba60d373e3aadc7b3b1a0592af4ac8e9ef64a600e20bc4a711ad1d426eec834",
    ),
    RegionSpec(
        "app_cmd_usbrb",
        0x084EF8C0,
        174,
        "1519aa64a43ffac938707403583471ecfb03447b1306f7b90d34154f79f65bc6",
    ),
    RegionSpec(
        "app_usb_debug_start",
        0x084EF81C,
        124,
        "f6e585b5e30931f747245febc8fd98a33067ea9953dd9978bba682e9e9f142c9",
    ),
    RegionSpec(
        "app_usb_cdc_start_tasks",
        0x084F065C,
        164,
        "cda28bba38e4872dc30b302c1d11213b5ed527435b8144b15fe2fa906d852409",
    ),
    RegionSpec(
        "app_usb_cdc_redirect_std",
        0x084F0778,
        168,
        "965cffc4a2cd481a4f0ab0b03819d397fc5cc8c1cd4644f78707f9bfd3d98469",
    ),
    RegionSpec(
        "app_usb_cdc_open_tty",
        0x084F0864,
        152,
        "9d090f7e9fa87d054bcb798b4da4432ad9af9ca070512cd8e44137386ea2e75d",
    ),
    RegionSpec(
        "app_usb_mgr_insert",
        0x089D9920,
        360,
        "fe944bb1d5f35b6554bb1f1354a5a91d1141ad84ba92a92d6f1a7e55214d4309",
    ),
    RegionSpec(
        "app_usb_mgr_find_dbg_file",
        0x089DA0A8,
        88,
        "a759b244124b967943961e4eb1c0272825d818ab37a222f0c29404991c6f59fe",
    ),
    RegionSpec(
        "app_pld_get_obj_id",
        0x082E2444,
        118,
        "8e923a8c48aa8856c1ee3e760e2c1a5d18d6675ea956207c708a82cadcbdb122",
    ),
    RegionSpec(
        "app_pld_source_classifier",
        0x082D2458,
        76,
        "e6d799b521a8f32496e93a37f1762cadcb7c359a6f40292b2224ddded96faf95",
    ),
    RegionSpec(
        "app_usb_cdc_descriptors",
        0x09F83E46,
        898,
        "151c117138c45c11353243c8f5fdeab6af68073fea4332db318bcd27354de8ff",
    ),
    RegionSpec(
        "app_hmi_source_table_data",
        0x0A1709E0,
        396,
        "58553b15fb3888e443e29fff5663675b8f70e37f0ea6c54076489d6ff04c1032",
    ),
)

BOT_REGIONS: tuple[RegionSpec, ...] = (
    RegionSpec(
        "bot_sys_hw_init",
        0x000128E0,
        312,
        "8caabff124c64253f4190fcfe79da66ccd9f26057f62f771d7428ed7f9e43658",
    ),
    RegionSpec(
        "bot_usr_app_init",
        0x00013F60,
        210,
        "2ad4ce58281a5b81ac3889775aea6658a9eefe72db8044dd568c19410c72db52",
    ),
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_cstr(data: bytes, mapping: AddressMap, addr: int, limit: int = 128) -> str:
    off = mapping.address_to_offset(addr, 1)
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end == -1:
        raise AppImageError(f"unterminated C string at {hex32(addr)}")
    return data[off:end].decode("ascii")


def _find_u32_refs(data: bytes, base: int, target: int) -> tuple[int, ...]:
    pat = struct.pack("<I", target)
    return tuple(base + i for i in range(0, len(data) - 3, 4) if data[i : i + 4] == pat)


def _verify_regions(
    data: bytes, base: int, specs: tuple[RegionSpec, ...]
) -> list[dict[str, Any]]:
    verified: list[dict[str, Any]] = []
    for spec in specs:
        off = spec.address - base
        if off < 0 or off + spec.size > len(data):
            raise AppImageError(
                f"region {spec.name} out of bounds at {hex32(spec.address)}"
            )
        actual = _sha256(data[off : off + spec.size])
        if actual != spec.expected_sha256:
            raise AppImageError(
                f"region {spec.name} SHA-256 mismatch: expected {spec.expected_sha256}, got {actual}"
            )
        verified.append(
            {
                "name": spec.name,
                "address": hex32(spec.address),
                "size_bytes": spec.size,
                "sha256": actual,
            }
        )
    return verified


def _decode_usb_string_descriptor(app: bytes, mapping: AddressMap, addr: int) -> str:
    off = mapping.address_to_offset(addr, 2)
    b_len = app[off]
    b_type = app[off + 1]
    if b_type != 0x03 or b_len < 4 or (b_len % 2) != 0:
        raise AppImageError(f"invalid USB string descriptor at {hex32(addr)}")
    return app[off + 2 : off + b_len].decode("utf-16-le")


def _parse_usb_device_descriptor(
    app: bytes, mapping: AddressMap, addr: int
) -> dict[str, Any]:
    off = mapping.address_to_offset(addr, 18)
    raw = app[off : off + 18]
    (
        b_len,
        b_type,
        bcd_usb,
        b_cls,
        b_sub,
        b_prot,
        max_p0,
        vid,
        pid,
        bcd_dev,
        i_mfg,
        i_prod,
        i_ser,
        n_cfg,
    ) = struct.unpack("<BBHBBBBHHHBBBB", raw)
    if b_len != 18 or b_type != 0x01:
        raise AppImageError(f"invalid USB device descriptor at {hex32(addr)}")
    return {
        "address": hex32(addr),
        "bcd_usb": f"0x{bcd_usb:04x}",
        "device_class": f"0x{b_cls:02x}",
        "device_subclass": f"0x{b_sub:02x}",
        "device_protocol": f"0x{b_prot:02x}",
        "max_packet_size_ep0": max_p0,
        "vendor_id": f"0x{vid:04x}",
        "product_id": f"0x{pid:04x}",
        "bcd_device": f"0x{bcd_dev:04x}",
        "i_manufacturer": i_mfg,
        "i_product": i_prod,
        "i_serial_number": i_ser,
        "num_configurations": n_cfg,
    }


def _parse_usb_endpoint(app: bytes, mapping: AddressMap, addr: int) -> dict[str, Any]:
    off = mapping.address_to_offset(addr, 7)
    b_len, b_type, ep_addr, bm_attr, max_pkt, interval = struct.unpack(
        "<BBBBHB", app[off : off + 7]
    )
    if b_len != 7 or b_type != 0x05:
        raise AppImageError(f"invalid USB endpoint descriptor at {hex32(addr)}")
    xfer_types = {0: "control", 1: "isochronous", 2: "bulk", 3: "interrupt"}
    return {
        "address": hex32(addr),
        "endpoint_address": f"0x{ep_addr:02x}",
        "direction": "IN" if (ep_addr & 0x80) else "OUT",
        "transfer_type": xfer_types[bm_attr & 0x03],
        "max_packet_size_bytes": max_pkt,
        "interval": interval,
    }


def _verify_usb_cdc_tty_and_refs(
    app: bytes, mapping: AddressMap
) -> tuple[str, int, int, int, int, int, tuple[int, ...]]:
    tty_path = _read_cstr(
        app, mapping, read_u32(app, mapping.address_to_offset(0x084F0908, 4))
    )
    if tty_path != "/tyCo/usb":
        raise AppImageError(f"expected '/tyCo/usb', got {tty_path!r}")
    tty_buf_size = read_u16(app, mapping.address_to_offset(0x084F08FC, 2))
    evt_prio = read_u16(app, mapping.address_to_offset(0x084F0700, 2))
    evt_stack = read_u16(app, mapping.address_to_offset(0x084F0702, 2))
    sig_prio = read_u16(app, mapping.address_to_offset(0x084F0704, 2))
    sig_stack = read_u16(app, mapping.address_to_offset(0x084F0706, 2))
    if (tty_buf_size, evt_prio, evt_stack, sig_prio, sig_stack) != (
        2048,
        160,
        5120,
        161,
        2048,
    ):
        raise AppImageError("unexpected USB CDC TTY/task parameters")

    debug_start_refs = _find_u32_refs(app, APP_BASE_ADDRESS, 0x084EF81C)
    if debug_start_refs != EXPECTED_CONSOLE_MODE_REFS:
        raise AppImageError(
            f"unexpected 0x084ef81c refs: {[hex32(x) for x in debug_start_refs]}"
        )
    return (
        tty_path,
        tty_buf_size,
        evt_prio,
        evt_stack,
        sig_prio,
        sig_stack,
        debug_start_refs,
    )


def _audit_usb_cdc_and_hotswap(app: bytes, mapping: AddressMap) -> dict[str, Any]:
    fs_dev = _parse_usb_device_descriptor(app, mapping, USB_CDC_FS_DEV_DESC_ADDR)
    hs_dev = _parse_usb_device_descriptor(app, mapping, USB_CDC_HS_DEV_DESC_ADDR)
    if (
        fs_dev["vendor_id"] != f"0x{EXPECTED_USB_VID:04x}"
        or fs_dev["product_id"] != f"0x{EXPECTED_USB_PID:04x}"
    ):
        raise AppImageError(
            f"unexpected USB VID/PID: {fs_dev['vendor_id']}:{fs_dev['product_id']}"
        )
    if (
        hs_dev["vendor_id"] != fs_dev["vendor_id"]
        or hs_dev["product_id"] != fs_dev["product_id"]
    ):
        raise AppImageError("FS/HS USB VID/PID mismatch")

    cfg_off = mapping.address_to_offset(USB_CDC_CFG_DESC_ADDR, 9)
    cfg_len, cfg_type, total_len, num_if, cfg_val, _, bm_attr, max_power = (
        struct.unpack("<BBHBBBBB", app[cfg_off : cfg_off + 9])
    )
    if cfg_len != 9 or cfg_type != 0x02 or total_len != 67 or num_if != 2:
        raise AppImageError("unexpected USB CDC configuration descriptor")

    if0_off = mapping.address_to_offset(USB_CDC_IF0_DESC_ADDR, 9)
    if0 = struct.unpack("<BBBBBBBBB", app[if0_off : if0_off + 9])
    if1_off = mapping.address_to_offset(USB_CDC_IF1_DESC_ADDR, 9)
    if1 = struct.unpack("<BBBBBBBBB", app[if1_off : if1_off + 9])
    if if0[5:8] != (0x02, 0x02, 0x01) or if1[5:8] != (0x0A, 0x00, 0x00):
        raise AppImageError("unexpected CDC-ACM interface class descriptors")

    acm_off = mapping.address_to_offset(USB_CDC_ACM_DESC_ADDR, 4)
    acm_caps = app[acm_off + 3]
    if acm_caps != 0x02:
        raise AppImageError(f"unexpected CDC ACM bmCapabilities: {acm_caps:#x}")

    str0_off = mapping.address_to_offset(USB_CDC_STR0_ADDR, 4)
    lang_id = struct.unpack("<H", app[str0_off + 2 : str0_off + 4])[0]
    if lang_id != 0x0409:
        raise AppImageError(f"unexpected USB LANGID: {lang_id:#x}")
    mfg = _decode_usb_string_descriptor(app, mapping, USB_CDC_STR1_ADDR)
    product = _decode_usb_string_descriptor(app, mapping, USB_CDC_STR2_ADDR)
    if mfg != EXPECTED_USB_MFG or product != EXPECTED_USB_PRODUCT:
        raise AppImageError(f"unexpected USB strings: {mfg!r}, {product!r}")

    (
        tty_path,
        tty_buf_size,
        evt_prio,
        evt_stack,
        sig_prio,
        sig_stack,
        debug_start_refs,
    ) = _verify_usb_cdc_tty_and_refs(app, mapping)

    return {
        "device_descriptors": {
            "full_speed": fs_dev,
            "high_speed": hs_dev,
            "device_qualifier_address": hex32(USB_CDC_DEV_QUAL_ADDR),
            "other_speed_config_address": hex32(USB_CDC_OTHER_CFG_ADDR),
        },
        "configuration": {
            "address": hex32(USB_CDC_CFG_DESC_ADDR),
            "total_length_bytes": total_len,
            "num_interfaces": num_if,
            "configuration_value": cfg_val,
            "bm_attributes": f"0x{bm_attr:02x}",
            "self_powered": bool(bm_attr & 0x40),
            "max_power_ma": max_power * 2,
        },
        "interfaces": {
            "control_cdc_acm": {
                "address": hex32(USB_CDC_IF0_DESC_ADDR),
                "class_subclass_protocol": "0x02/0x02/0x01 (CDC ACM AT)",
                "acm_bm_capabilities": f"0x{acm_caps:02x} (LineCoding + ControlLineState + SerialState)",
                "interrupt_endpoint": _parse_usb_endpoint(
                    app, mapping, USB_CDC_EP_INT_ADDR
                ),
            },
            "data_cdc": {
                "address": hex32(USB_CDC_IF1_DESC_ADDR),
                "class_subclass_protocol": "0x0a/0x00/0x00 (CDC Data)",
                "full_speed_endpoints": [
                    _parse_usb_endpoint(app, mapping, USB_CDC_EP_FS_OUT_ADDR),
                    _parse_usb_endpoint(app, mapping, USB_CDC_EP_FS_IN_ADDR),
                ],
                "high_speed_endpoints": [
                    _parse_usb_endpoint(app, mapping, USB_CDC_EP_HS_OUT_ADDR),
                    _parse_usb_endpoint(app, mapping, USB_CDC_EP_HS_IN_ADDR),
                ],
            },
        },
        "strings": {
            "lang_id": f"0x{lang_id:04x}",
            "manufacturer": mfg,
            "product": product,
        },
        "tty_line_discipline": {
            "device_path": tty_path,
            "open_handler": hex32(0x084F0864),
            "redirect_handler": hex32(0x084F0778),
            "ring_buffer_bytes": tty_buf_size,
            "ioctl_command": "FIOSETOPTIONS (3)",
            "ioctl_options_mask": "0x7f (OPT_TERMINAL: OPT_ECHO | OPT_CRMOD | OPT_TANDEM | OPT_7_BIT | OPT_MON_TRAP | OPT_ABORT | OPT_LINE)",
            "cancels_prior_serial_read_via_fiocancel": True,
            "cdc_tasks": [
                {
                    "name": "tCdcEvtChk",
                    "entry": hex32(0x084F0584),
                    "vxworks_priority": evt_prio,
                    "stack_bytes": evt_stack,
                },
                {
                    "name": "tCdcSigWatch",
                    "entry": hex32(0x084F04F4),
                    "vxworks_priority": sig_prio,
                    "stack_bytes": sig_stack,
                },
            ],
        },
        "activation_entry_points": {
            "debug_start_function": hex32(0x084EF81C),
            "all_u32_refs_in_app": [hex32(x) for x in debug_start_refs],
            "triggers": [
                "USB stick with /x/UsbDebugStart.ivanaX (0x089d9920 -> 0x089da0a8 -> 0x084ef81c(2))",
                "Physical secret button combo PUSHAUDIO x3 -> MAP x3 -> PUSHAUDIO x3 (0x0914d390 -> 0x084ef81c(2))",
                "Console command usbrb 2 (0x084ef8c0 -> 0x084ef81c(2))",
            ],
        },
        "same_boot_hotswap_verdict": {
            "stage1_mfm1_mfdp_preserved_across_usb_to_cdc": True,
            "reason": (
                "Normal USB stick removal does not clear [0x0eccd510, 0x0ecce510) or OSM_Malloc allocations. "
                "Re-inserting a UsbDebugStart.ivanaX stick probes 0x089da0a8 before normal recognition "
                "(0x089d9e34), calls 0x084ef81c(2), and parks only the USB_Mgr task on semTake(-1); "
                "pressing PUSHAUDIO x3 -> MAP x3 -> PUSHAUDIO x3 enters 0x084ef81c(2) directly without a second stick. "
                "HDLMFD_Task (151), MGR_CAN SCIF ISR, stage1, active MFM1, and active MFDP keep running uninterrupted."
            ),
        },
    }


def _audit_production_console_gates(
    app: bytes, bot: bytes, mapping: AddressMap
) -> dict[str, Any]:
    app_shell_gate_refs = _find_u32_refs(app, APP_BASE_ADDRESS, 0x0CB5DC50)
    if app_shell_gate_refs != EXPECTED_SHELL_GATE_REFS:
        raise AppImageError(
            f"unexpected 0x0cb5dc50 refs: {[hex32(x) for x in app_shell_gate_refs]}"
        )

    # Confirm exact literals in APP 0x08004ac0 and BOT 0x00013f60
    app_literals = {
        "tShell_tid_ptr": read_u32(app, mapping.address_to_offset(0x08004BB4, 4)),
        "suppress_flag_ptr": read_u32(app, mapping.address_to_offset(0x08004BB8, 4)),
        "sys_shell_skip_ptr": read_u32(app, mapping.address_to_offset(0x08004BBC, 4)),
        "hw_mode_reg": read_u32(app, mapping.address_to_offset(0x08004BC8, 4)),
        "ioGlobalStdSet": read_u32(app, mapping.address_to_offset(0x08004BCC, 4)),
        "logFdSet": read_u32(app, mapping.address_to_offset(0x08004BD0, 4)),
        "scif6_scscr_reg": read_u32(app, mapping.address_to_offset(0x08004BD4, 4)),
    }
    if (
        app_literals["tShell_tid_ptr"] != 0x0CB5DC48
        or app_literals["sys_shell_skip_ptr"] != 0x0CB5DC50
        or app_literals["hw_mode_reg"] != 0xB80F0022
        or app_literals["scif6_scscr_reg"] != 0xFF926008
    ):
        raise AppImageError(f"unexpected APP usrAppInit literals: {app_literals}")

    bot_hw_mode = struct.unpack_from("<I", bot, 0x00014064)[0]
    bot_scscr = struct.unpack_from("<I", bot, 0x00014078)[0]
    if bot_hw_mode != 0xB80F0022 or bot_scscr != 0xFF926008:
        raise AppImageError(
            f"unexpected BOT usrAppInit literals: {hex32(bot_hw_mode)}, {hex32(bot_scscr)}"
        )

    # Verify byte-identity of sysHwInit (0x08003500 vs 0x000128e0)
    app_syshw = app[0x08003500 - APP_BASE_ADDRESS : 0x08003500 - APP_BASE_ADDRESS + 312]
    bot_syshw = bot[0x000128E0 : 0x000128E0 + 312]
    if app_syshw != bot_syshw:
        raise AppImageError(
            "APP and BOT sysHwInit 312-byte bodies are no longer identical"
        )

    # Verify /tyCo/0 serial defaults in usrRoot
    serial_buf = read_u16(app, mapping.address_to_offset(0x092A507E, 2))
    serial_baud = read_u16(app, mapping.address_to_offset(0x092A5080, 2))
    if serial_buf != 512 or serial_baud != 9600:
        raise AppImageError(
            f"unexpected usrRoot /tyCo/0 defaults: buf={serial_buf}, baud={serial_baud}"
        )

    # Verify MMU protect flag 0x0cb5dafc refs (only sysHwInit 0x080036dc and usrRoot 0x092a508c)
    mmu_flag_refs = _find_u32_refs(app, APP_BASE_ADDRESS, 0x0CB5DAFC)
    if mmu_flag_refs != (0x080036DC, 0x092A508C):
        raise AppImageError(
            f"unexpected MMU flag 0x0cb5dafc refs: {[hex32(x) for x in mmu_flag_refs]}"
        )

    return {
        "hardware_strap_register": hex32(0xB80F0022),
        "strap_expression": "(~*(uint16_t *)0xb80f0022) & 0x38",
        "serial_uart_disabled_straps": {
            "masked_values": ["0x00 (mode 1)", "0x08 (mode 2)", "0x28 (mode 6)"],
            "app_function": hex32(0x08004AC0),
            "bot_function": hex32(0x00013F60),
            "actions": [
                "ioGlobalStdSet(0, -1)",
                "ioGlobalStdSet(1, -1)",
                "ioGlobalStdSet(2, -1)",
                "logFdSet(-1)",
                "*(uint16_t *)0xff926008 = 0 (SH7770 SCIF6 SCSCR = 0)",
            ],
            "usrRoot_serial_defaults_before_disable": {
                "device": "/tyCo/0",
                "ring_buffer_bytes": serial_buf,
                "baud": serial_baud,
                "ioctl_options": "0x7f (OPT_TERMINAL)",
            },
        },
        "mmu_text_protection_strap": {
            "app_sys_hw_init": hex32(0x08003500),
            "bot_sys_hw_init": hex32(0x000128E0),
            "sys_hw_init_312b_identical_between_app_and_bot": True,
            "mmu_protect_flag": hex32(0x0CB5DAFC),
            "enabled_only_for_dev_straps": [
                "0x10 (mode 3)",
                "0x18 (mode 4)",
                "0x30 (mode 7)",
            ],
            "production_straps_0x00_0x08_write_0xffc00030": hex32(0x000E0000),
            "production_mmu_text_write_protection_enabled": False,
        },
        "sys_shell_production_availability": {
            "sys_shell_entry": hex32(0x082C2100),
            "vxworks_priority": 102,
            "line_buffer_bytes": 80,
            "prompt_selector_reg": hex32(0xB8010006),
            "skip_flag_address": hex32(0x0CB5DC50),
            "skip_flag_refs": [hex32(x) for x in app_shell_gate_refs],
            "vxworks_tshell_init_address": hex32(0x09350D80),
            "vxworks_tshell_init_callers": 0,
            "spawned_on_production_units": True,
            "usb_cdc_bypasses_serial_strap_disable": True,
            "mechanism": (
                "Because VxWorks tShell (0x09350d80) has zero callers and 0x0cb5dc54 is zero, "
                "0x0cb5dc50 stays 0 and SYS_shell is spawned at boot even when 0x08004ac0 disables "
                "SCIF6 (fd 0..2 = -1). Invoking 0x084ef81c(2) via /x/UsbDebugStart.ivanaX or "
                "PUSHAUDIO x3 -> MAP x3 -> PUSHAUDIO x3 redirects global fd 0..2 and logFd to "
                "/tyCo/usb, bringing the running SYS_shell (xanavi>) online without modifying NOR flash."
            ),
        },
        "command_handler_production_gates": {
            "shell_dispatcher_0x082c1f52_has_mode_gate": False,
            "mfd_0x091e1028_has_mode_gate": False,
            "mfd_p1_5_input_value_available_when_console_attached": True,
            "sys_0x082c0100_has_mode_gate": False,
            "switch_0x0914e900_has_mode_gate": False,
            "usbrb_0x084ef8c0_has_mode_gate": False,
            "m_d_call_in_shared_254_entry_registry": True,
        },
    }


def _audit_hmi_source_table_lifetime(app: bytes, mapping: AddressMap) -> dict[str, Any]:
    off = mapping.address_to_offset(HMI_SOURCE_TABLE_BASE, HMI_SOURCE_TABLE_SIZE)
    raw = app[off : off + HMI_SOURCE_TABLE_SIZE]
    nonzero_words = sum(
        1
        for i in range(0, HMI_SOURCE_TABLE_SIZE, 4)
        if struct.unpack_from("<I", raw, i)[0] != 0
    )
    if nonzero_words != 0:
        raise AppImageError(
            f"expected all-zero initial HMI source table, found {nonzero_words} nonzero words"
        )

    refs_in_span: dict[int, list[int]] = {}
    for i in range(0, len(app) - 3, 4):
        v = struct.unpack_from("<I", app, i)[0]
        if HMI_SOURCE_TABLE_BASE - 16 <= v < HMI_SOURCE_TABLE_END:
            refs_in_span.setdefault(v, []).append(APP_BASE_ADDRESS + i)

    base_refs = tuple(refs_in_span.get(HMI_SOURCE_TABLE_BASE, ()))
    val0_refs = tuple(refs_in_span.get(HMI_SOURCE_TABLE_BASE + 4, ()))
    if (
        base_refs != EXPECTED_HMI_SRC_BASE_REFS
        or val0_refs != EXPECTED_HMI_SRC_VAL0_REFS
    ):
        raise AppImageError(f"unexpected HMI source table refs: {refs_in_span}")
    if set(refs_in_span.keys()) != {HMI_SOURCE_TABLE_BASE, HMI_SOURCE_TABLE_BASE + 4}:
        raise AppImageError(
            f"unexpected interior pointers into HMI source table: {sorted(refs_in_span.keys())}"
        )

    setter_refs = _find_u32_refs(app, APP_BASE_ADDRESS, 0x091E58D8)
    if setter_refs != EXPECTED_SET_SOURCE_OVERRIDE_REFS:
        raise AppImageError(
            f"unexpected MFD_HMI_setSourceOverride refs: {[hex32(x) for x in setter_refs]}"
        )

    return {
        "table_address": hex32(HMI_SOURCE_TABLE_BASE),
        "table_end_exclusive": hex32(HMI_SOURCE_TABLE_END),
        "slot_count": HMI_SOURCE_TABLE_SLOTS,
        "entry_bytes": HMI_SOURCE_TABLE_ENTRY_BYTES,
        "total_bytes": HMI_SOURCE_TABLE_SIZE,
        "section": ".data (below data_end 0x0a1cf3d0)",
        "initial_nonzero_words_in_app_bin": nonzero_words,
        "exhaustive_aligned_u32_refs_in_span": {
            hex32(HMI_SOURCE_TABLE_BASE): [hex32(x) for x in base_refs],
            hex32(HMI_SOURCE_TABLE_BASE + 4): [hex32(x) for x in val0_refs],
        },
        "sole_stock_reader": hex32(0x091E44B8),
        "sole_stock_writer": hex32(0x091E58D8),
        "sole_stock_writer_caller_refs": [hex32(x) for x in setter_refs],
        "sole_stock_writer_caller": "0x091e1028 (mfd 5 console command)",
        "cleared_on_ign_off": False,
        "cleared_on_page_or_sheet_switch": False,
        "cleared_or_saved_by_mtrinfo_dat": False,
        "lifetime_verdict": "RAM-only, whole-boot persistent with zero competing stock writers",
    }


def _audit_pld_object5_seam(app: bytes, mapping: AddressMap) -> dict[str, Any]:
    insn_word = read_u16(app, mapping.address_to_offset(0x082E2472, 2))
    if insn_word != 0xE901:
        raise AppImageError(
            f"expected mov #1,r9 (0xe901) at 0x082e2472, got {insn_word:#06x}"
        )
    return {
        "status": "static design seam verified; no binary patch emitted",
        "pld_get_obj_id_address": hex32(0x082E2444),
        "source_classifier_address": hex32(0x082D2458),
        "three_required_patch_points": [
            {
                "part": 1,
                "address": hex32(0x082E2472),
                "stock_word": f"0x{insn_word:04x}",
                "stock_insn": "mov #1,r9 (legacy CF DataVol slot 1)",
                "candidate_word": "0xe903",
                "candidate_insn": "mov #3,r9 (native USB DataVol slot 3)",
            },
            {
                "part": 2,
                "address": hex32(0x082D2458),
                "stock_behavior": "accepts only object 6 (DVD -> 1) and object 1 (HDD switch); returns 0 for object 5",
                "required_change": "accept object 5 and return the selected removable-media source class",
            },
            {
                "part": 3,
                "stock_behavior": "all 14 reviewed SYS_Load source transitions select only objects 1, 6, or sentinel 7",
                "required_change": "add an explicit controlled transition selecting object 5",
            },
        ],
        "stock_dvd_rollback_untouched": True,
        "dvd_object_and_slot": {"object": 6, "data_vol_slot": 0},
    }


def analyze_contracts(app_path: Path, bot_path: Path) -> dict[str, Any]:
    app = app_path.read_bytes()
    bot = bot_path.read_bytes()
    if len(app) != EXPECTED_APP_SIZE or _sha256(app) != EXPECTED_APP_SHA256:
        raise AppImageError("input APP.BIN does not match exact X2J92044 identity")
    if len(bot) != EXPECTED_BOT_SIZE or _sha256(bot) != EXPECTED_BOT_SHA256:
        raise AppImageError("input BOT0001 does not match exact X2ED0001 identity")

    mapping = AddressMap(APP_BASE_ADDRESS, len(app))
    return {
        "schema_version": SCHEMA_VERSION,
        "status": "PASS: USB CDC-ACM descriptors, production console strap gates, Input Value lifetime, and PLD object-5 seam verified statically",
        "inputs": {
            "app": {
                "path": DEFAULT_APP_PATH.as_posix(),
                "size_bytes": len(app),
                "sha256": _sha256(app),
            },
            "bot": {
                "path": DEFAULT_BOT_PATH.as_posix(),
                "size_bytes": len(bot),
                "sha256": _sha256(bot),
            },
        },
        "usb_cdc_and_hotswap": _audit_usb_cdc_and_hotswap(app, mapping),
        "production_console_gates": _audit_production_console_gates(app, bot, mapping),
        "hmi_source_table_lifetime": _audit_hmi_source_table_lifetime(app, mapping),
        "pld_object5_usb_seam": _audit_pld_object5_seam(app, mapping),
        "verified_app_regions": _verify_regions(app, APP_BASE_ADDRESS, APP_REGIONS),
        "verified_bot_regions": _verify_regions(bot, 0, BOT_REGIONS),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, default=DEFAULT_APP_PATH)
    parser.add_argument("--bot", type=Path, default=DEFAULT_BOT_PATH)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", type=Path)
    args = parser.parse_args(argv)

    report = analyze_contracts(args.app, args.bot)
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    if args.check is not None:
        existing = args.check.read_text(encoding="utf-8")
        if existing != rendered:
            print(f"MISMATCH: {args.check} differs from live analysis", file=sys.stderr)
            return 1
        print(f"PASS: {args.check} matches live binary verification")
    if args.output is None and args.check is None:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

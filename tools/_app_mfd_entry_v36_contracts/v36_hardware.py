"""Software-side V36 parking-brake, camera, and audio/amplifier contracts."""

from __future__ import annotations

import struct
from typing import Any

from tools._app_mfd_entry_v36_contracts.common import (
    BASE_ADDRESS,
    SIGNAL_NAMES,
    cstr,
    u8,
    u32,
)


def _decode_gpio_table(blob: bytes) -> list[dict[str, Any]]:
    gpio_entries: list[dict[str, Any]] = []
    va = 0x0963AC60
    while True:
        reg, width, bit_pos, count, dst_bit = struct.unpack_from(
            "<5I", blob, va - BASE_ADDRESS
        )
        if reg == 0x01950432:
            break
        signals = [
            {
                "bit": dst_bit + i,
                "mask": f"0x{1 << (dst_bit + i):05x}",
                "name": SIGNAL_NAMES[dst_bit + i],
            }
            for i in range(count)
        ]
        gpio_entries.append(
            {
                "table_entry_va": f"0x{va:08x}",
                "mmio_reg": f"0x{reg:08x}",
                "read_width_code": width,
                "bit_pos": bit_pos,
                "bit_count": count,
                "dst_bit": dst_bit,
                "signals": signals,
            }
        )
        va += 20
    if len(gpio_entries) != 13:
        raise ValueError(
            f"Expected 13 /SIGNAL GPIO descriptors at 0x0963ac60, got {len(gpio_entries)}"
        )
    return gpio_entries


def _verify_polarity_masks(
    blob: bytes,
) -> tuple[int, int, list[str], list[str]]:
    keep_mask = u32(blob, 0x0831A99C)
    inv_mask_raw = u32(blob, 0x0831A9A0)
    valid_18 = u32(blob, 0x0831A9A4)
    inv_mask = inv_mask_raw & valid_18
    if (keep_mask, inv_mask, valid_18) != (0x0001FC6F, 0x00020390, 0x0003FFFF):
        raise ValueError(
            f"Unexpected GMGR_SGNL polarity masks: keep=0x{keep_mask:x} inv=0x{inv_mask:x} valid=0x{valid_18:x}"
        )
    if (keep_mask & inv_mask) != 0 or (keep_mask | inv_mask) != valid_18:
        raise ValueError("GMGR_SGNL keep/invert masks do not partition 0x0003ffff")

    inverted_signals = [SIGNAL_NAMES[b] for b in range(18) if inv_mask & (1 << b)]
    non_inverted_signals = [SIGNAL_NAMES[b] for b in range(18) if keep_mask & (1 << b)]
    if (
        "BRK" not in non_inverted_signals
        or "RV" not in inverted_signals
        or "IGN" not in inverted_signals
    ):
        raise ValueError("Unexpected BRK/RV/IGN polarity classification")
    return keep_mask, inv_mask, inverted_signals, non_inverted_signals


def _decode_can_signal_table(blob: bytes) -> list[dict[str, Any]]:
    can_decode = []
    for i in range(3):
        base = 0x09642D08 + i * 16
        can_id = u32(blob, base)
        byte_p = u8(blob, base + 4)
        bit_p = u8(blob, base + 5)
        bit_mask = u8(blob, base + 6)
        sgnl_bit = u32(blob, base + 8)
        on_v = u8(blob, base + 12)
        off_v = u8(blob, base + 13)
        bit_idx = sgnl_bit.bit_length() - 1
        can_decode.append(
            {
                "can_id": f"0x{can_id:03x}",
                "byte_pos_1based": byte_p,
                "bit_pos": bit_p,
                "bit_mask": f"0x{bit_mask:02x}",
                "signal_bit_mask": f"0x{sgnl_bit:04x}",
                "signal_name": SIGNAL_NAMES[bit_idx],
                "on_value": on_v,
                "off_value": off_v,
            }
        )
    if [(e["can_id"], e["signal_name"]) for e in can_decode] != [
        ("0x548", "RV"),
        ("0x548", "BRK"),
        ("0x558", "ILL_DET"),
    ]:
        raise ValueError(f"Unexpected GMGR_SGNL CAN decode table: {can_decode}")
    return can_decode


def _verify_camera_and_audio_literals(blob: bytes) -> None:
    if cstr(blob, 0x09F2CB14) != "PMGR_Camera_CenterPNTStart 0x002 Error\n":
        raise ValueError("PMGR_Camera_CenterPNTStart 0x002 error string mismatch")
    if cstr(blob, 0x09F2CB3C) != "PMGR_Camera_CenterPNTStart 0x7c0 Error\n":
        raise ValueError("PMGR_Camera_CenterPNTStart 0x7c0 error string mismatch")
    if cstr(blob, 0x09C5517C) != "SYS_CNF_ITM_ANTICIPATORYLINE ERROR\n":
        raise ValueError("DataId 28 error string mismatch")

    if u32(blob, 0x08D7EDE8) != 0x0C645C5C or u32(blob, 0x08D7EDEC) != 0x082C5330:
        raise ValueError("0x08d7ebac audio frame buffer/SYS_CNF literal mismatch")
    if u32(blob, 0x08480678) != 0x0D3CA590 or u32(blob, 0x08480674) != 0x082C5330:
        raise ValueError("0x084805a0 DataId 31 cache literal mismatch")
    if u32(blob, 0x08814A74) != 0x082C5330 or u32(blob, 0x08814A78) != 0x088149DC:
        raise ValueError("0x08814a24 DataId 31 sound-tuning literal mismatch")
    if u32(blob, 0x08830548) != 0x082C5330 or u32(blob, 0x0883054C) != 0x082C22E8:
        raise ValueError("0x08830488 DataId 31 mode-selector literal mismatch")


def analyze_v36_hardware_subsystems(blob: bytes) -> dict[str, Any]:
    gpio_entries = _decode_gpio_table(blob)
    keep_mask, inv_mask, inverted_signals, non_inverted_signals = (
        _verify_polarity_masks(blob)
    )
    can_decode = _decode_can_signal_table(blob)

    renault_hw_mask = u32(blob, 0x0831A1B4)
    nissan_hw_mask = u32(blob, 0x0831A1B8)
    if (renault_hw_mask, nissan_hw_mask) != (0x0007FD3B, 0x0003FDFF):
        raise ValueError(
            f"Unexpected GMGR_SGNL HW masks: renault=0x{renault_hw_mask:x} nissan=0x{nissan_hw_mask:x}"
        )

    _verify_camera_and_audio_literals(blob)

    return {
        "parking_brake_and_signals": {
            "device_name": "/SIGNAL",
            "driver_init_va": "0x08301f48",
            "gpio_poll_va": "0x08302110",
            "debounce_va": "0x083021e8",
            "debounce_samples": 5,
            "gpio_table_va": "0x0963ac60",
            "gpio_descriptor_count": len(gpio_entries),
            "gpio_descriptors": gpio_entries,
            "gmgr_sgnl_polarity_va": "0x0831a970",
            "gmgr_sgnl_override_va": "0x0831a9bc",
            "software_inverted_mask": f"0x{inv_mask:05x}",
            "software_non_inverted_mask": f"0x{keep_mask:05x}",
            "software_inverted_signals": inverted_signals,
            "software_non_inverted_signals": non_inverted_signals,
            "brk_signal_bit": "0x00040",
            "brk_polarity_configurable_via_sys_cnf": False,
            "brk_software_inverted": False,
            "rv_and_ign_software_inverted": True,
            "nissan_hw_effective_mask": f"0x{nissan_hw_mask:05x}",
            "renault_hw_effective_mask": f"0x{renault_hw_mask:05x}",
            "can_signal_fallback_va": "0x0831b680",
            "can_signal_fallback_gate": "(SYS_InfoRead(0x3e) & 7) == 4 (Renault only; disabled on Nissan/Infiniti)",
            "can_signal_table_va": "0x09642d08",
            "can_signal_entries": can_decode,
            "regulation_bypass_flags": {
                "flag_byte_va": "0x09f7480d",
                "navi_regulation_reader_va": "0x08a84794",
                "audio_regulation_reader_va": "0x08a847c4",
                "bypass_bit_0x40_va": "0x082c03d8",
                "bypass_bit_0x01_va": "0x082c02fc",
                "hmi_global_values_va": "0x0e74627c",
            },
        },
        "camera_subsystem": {
            "hw_strap_api": "SYS_InfoRead(0x3e) -> class=(val&0x18), type=(val&7), SYS_INF_NAVT_SCAMERA=(val&0x20)",
            "hw_strap_debug_funcs": ["0x0888b15c", "0x0888b220", "0x0888b2dc"],
            "data_id_27_camera_system_consumer_va": "0x08d7a294",
            "data_id_27_sdc_and_rlamp_logic": "Checks DataId 27 == 3 or 0x08c4ea58() == 5 or 0x082c22e8(8, 1) == 1 -> reads GMGR_SGNL 0x12 (SDC) and 0x17 (R_LAMP); SDC is masked off by 0x0831a9bc when SYS_InfoRead(0x3e) in {1, 9}",
            "data_id_28_anticipatory_line_consumers": [
                "0x08d7b29c",
                "0x08d7bf6c",
                "0x09264c2c",
            ],
            "pmgr_camera_center_pnt_start_va": "0x09264c2c",
            "pmgr_camera_required_can_handles": [
                "0x002 (steering angle)",
                "0x7c0 (camera/AVM calibration)",
            ],
            "video_mux_va": "0x0831aa28",
            "video_mux_modes": {
                "1_MAP_RGB": {"0x18": 1},
                "2_REAR_CAMERA": {"0x14": 0, "0x18": 1, "0x27": 0, "0x28": 1},
                "3_SIDE_CAMERA": {"0x14": 1, "0x18": 1, "0x27": 1, "0x28": 0},
                "4_AUX_VIDEO": {"0x15": 0, "0x18": 1, "0x27": 1, "0x28": 1},
            },
        },
        "audio_amp_subsystem": {
            "data_id": 31,
            "data_id_name": "Output information",
            "frame_packer_va": "0x08d7ebac",
            "frame_buffer_va": "0x0c645c5c",
            "frame_size_bytes": 18,
            "frame_valid_data_id_31_values": [0, 1, 2],
            "frame_rejected_data_id_31_mask": "value & 3 == 3",
            "frame_packed_inputs": [
                "DataId 3 (destination)",
                "DataId 31 (Output information)",
                "DataId 4 (Steering SW)",
                "SYS_InfoRead(0x3e) (NAVI Type + SCAMERA)",
                "DataId 32/33 (Antenna 1/2)",
                "DataId 5 (Steering)",
            ],
            "cache_init_va": "0x084805a0",
            "cached_global_va": "0x0d3ca590",
            "sndtn_consumer_va": "0x08814a24",
            "sndtn_fallback_va": "0x088149dc",
            "mode_selector_va": "0x08830488",
            "mode_selector_rule": "Returns 1 on Renault (type==4) or PREMIUM (type==3) with external amp feature 0x082c22e8(4,0)==1 and DataId 31==1; returns 2 for DataId 31==0/2 or non-PREMIUM/no-ext-amp",
        },
    }

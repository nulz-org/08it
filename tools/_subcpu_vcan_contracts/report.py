"""Report assembly for V-CAN Sub-CPU and SH-4 APP.BIN host contracts."""

from __future__ import annotations

import json
import struct
from typing import Any

from tools._subcpu_vcan_contracts.models import (
    _check_anchors,
    decode_afcan_bit_timing,
    decode_uarta0_baud,
    eac_sum_be,
    load_registered_image,
    model_afcan_c0midh_write,
    model_diag_timeout_fsm,
    model_rx_mb_allocator,
    sha256_bytes,
)
from tools._subcpu_vcan_contracts.specs import (
    APP_ANCHORS,
    APP_BASE,
    HOST_TO_SUBCPU_COMMANDS,
    MMIO_PERIPHERALS,
    OWNED_APP_ID,
    PLATFORM_EVIDENCE_PATH,
    SUBCPU_ANCHORS,
    SUBCPU_BASE,
    SUBCPU_CODE_END,
    SUBCPU_IMAGE_ID,
    SUBCPU_SEG0_FILE_OFF,
    SUBCPU_SEG0_SIZE,
    SUBCPU_TO_HOST_COMMANDS,
)


def _s_u8(seg0: bytes, va: int) -> int:
    return seg0[va - SUBCPU_BASE]


def _s_u16(seg0: bytes, va: int) -> int:
    return struct.unpack_from("<H", seg0, va - SUBCPU_BASE)[0]


def _s_u32(seg0: bytes, va: int) -> int:
    return struct.unpack_from("<I", seg0, va - SUBCPU_BASE)[0]


def _a_u32(app_raw: bytes, va: int) -> int:
    return struct.unpack_from("<I", app_raw, va - APP_BASE)[0]


def _verify_container_and_tail(sub_raw: bytes) -> tuple[bytes, dict[str, Any]]:
    hdr_ver = sub_raw[0:4].split(b"\x00", 1)[0].decode("ascii")
    seg_cnt = struct.unpack_from("<I", sub_raw, 0x40)[0]
    seg_off, seg_size = struct.unpack_from("<2I", sub_raw, 0x50)
    seg_tag = sub_raw[0x58:0x70].split(b"\x00", 1)[0].decode("ascii")
    if seg_cnt != 1 or seg_off != SUBCPU_SEG0_FILE_OFF or seg_size != SUBCPU_SEG0_SIZE:
        raise ValueError(
            f"unexpected VCAN_SUB.BIN segment geometry: cnt={seg_cnt} off={seg_off} size={seg_size}"
        )
    trailing_be_word = struct.unpack_from(">I", sub_raw, len(sub_raw) - 4)[0]
    eac_be = eac_sum_be(sub_raw)
    body_sum = eac_sum_be(sub_raw[:-4])
    if eac_be != 1:
        raise ValueError(
            f"VCAN_SUB.BIN big-endian end-around-carry sum mismatch: 0x{eac_be:08x} != 0x00000001"
        )
    seg0 = sub_raw[seg_off : seg_off + seg_size]
    tail_ver = _s_u8(seg0, 0x0001FFE0)
    tail_year = (_s_u8(seg0, 0x0001FFE1) << 8) | _s_u8(seg0, 0x0001FFE2)
    tail_month = _s_u8(seg0, 0x0001FFE3)
    tail_day = _s_u8(seg0, 0x0001FFE4)
    if (tail_ver, tail_year, tail_month, tail_day) != (0x19, 2012, 2, 21):
        raise ValueError("tail version/date mismatch")

    return seg0, {
        "hdr_ver": hdr_ver,
        "seg_off": seg_off,
        "seg_size": seg_size,
        "seg_tag": seg_tag,
        "seg0_sha": sha256_bytes(seg0),
        "trailing_be_word": trailing_be_word,
        "body_sum": body_sum,
        "eac_be": eac_be,
        "tail_ver": tail_ver,
        "tail_build_date": f"{tail_year:04d}-{tail_month:02d}-{tail_day:02d}",
    }


def _verify_afcan_config(seg0: bytes) -> dict[str, Any]:
    ch_count = _s_u32(seg0, 0x000158CC)
    c0gm_base = _s_u32(seg0, 0x000158D4)
    c0ctrl_base = _s_u32(seg0, 0x000158D8)
    c0mb_base = _s_u32(seg0, 0x000158DC)
    c0gmcs = _s_u8(seg0, 0x000158E0)
    c0ie = _s_u16(seg0, 0x000158E2)
    c0ctrl_init = _s_u8(seg0, 0x000158E4)
    c0brp = _s_u8(seg0, 0x000158E9)
    c0btr = _s_u16(seg0, 0x000158EA)
    masks = [_s_u32(seg0, 0x000158F0 + i * 4) for i in range(4)]
    mb_start = _s_u8(seg0, 0x00015900)
    mb_count = _s_u8(seg0, 0x00015901)
    total_mbs = _s_u8(seg0, 0x00015902)
    mconfs = [_s_u8(seg0, 0x00015904 + i) for i in range(32)]
    mflags = [_s_u8(seg0, 0x00015924 + i) for i in range(32)]
    if (
        ch_count != 1
        or c0gm_base != 0x03FEC000
        or c0ctrl_base != 0x03FEC040
        or c0mb_base != 0x03FEC100
    ):
        raise ValueError("unexpected AFCAN0 register base table")
    if masks != [0x1FFFFFFF] * 4:
        raise ValueError(f"unexpected AFCAN0 masks: {masks}")
    if mb_start != 0 or mb_count != 32 or total_mbs != 32:
        raise ValueError("unexpected AFCAN0 MB count")
    if mconfs[:31] != [0x89] * 31 or mconfs[31] != 0x01:
        raise ValueError(
            "unexpected AFCAN0 MCONF split (expected 31 RX 0x89 + 1 TX 0x01)"
        )
    if mflags[:31] != [0x00] * 31 or mflags[31] != 0x88:
        raise ValueError("unexpected AFCAN0 MFLAGS split")

    bit_timing = decode_afcan_bit_timing(c0gmcs, c0brp, c0btr, fcan_hz=32_000_000)
    if bit_timing["derived_baud_bps"] != 500_000:
        raise ValueError(f"unexpected derived CAN baud: {bit_timing}")
    return {
        "ch_count": ch_count,
        "c0gm_base": c0gm_base,
        "c0ctrl_base": c0ctrl_base,
        "c0mb_base": c0mb_base,
        "c0ie": c0ie,
        "c0ctrl_init": c0ctrl_init,
        "masks": masks,
        "total_mbs": total_mbs,
        "bit_timing": bit_timing,
    }


def _verify_uarta0_and_instructions(seg0: bytes, app_raw: bytes) -> dict[str, Any]:
    uarta0_bytes = seg0[0x0001132A - SUBCPU_BASE : 0x0001132A - SUBCPU_BASE + 44]
    if (
        b"\x20\x5e\x46\x00" not in uarta0_bytes
        or b"\x20\x6e\x14\x00" not in uarta0_bytes
    ):
        raise ValueError(
            "UARTA0 UA0CTL2=0x46 / UA0OPT0=0x14 immediates not found in 0x0001132a"
        )
    app_scpu_baud = _a_u32(app_raw, 0x08856004)
    if app_scpu_baud != 230400:
        raise ValueError(
            f"unexpected APP.BIN /SUBCPU baud literal at 0x08856004: {app_scpu_baud}"
        )

    off_bug_bytes = seg0[0x0001370E - SUBCPU_BASE : 0x00013716 - SUBCPU_BASE]
    if off_bug_bytes != bytes.fromhex("200e1f00e179c305"):
        raise ValueError(
            f"unexpected allocator bound check bytes at 0x0001370e: {off_bug_bytes.hex()}"
        )
    shl_bytes = seg0[0x000137C4 - SUBCPU_BASE : 0x000137CC - SUBCPU_BASE]
    shl_hex = shl_bytes.hex()
    if shl_hex != "0678c27a6b7f0c00":
        raise ValueError(
            f"unexpected C0MIDH shift/store bytes at 0x000137c4: {shl_hex}"
        )

    ram_init_bytes = seg0[0x00012A20 - SUBCPU_BASE : 0x00012A20 - SUBCPU_BASE + 244]
    for size_const in (0x0364, 0x00F8, 0x026C, 0x04B0, 0x0168):
        if struct.pack("<H", size_const) not in ram_init_bytes:
            raise ValueError(
                f"expected RAM array size 0x{size_const:04x} missing in 0x00012a20"
            )

    return {
        "app_scpu_baud": app_scpu_baud,
        "uarta0_timing": decode_uarta0_baud(0x00, 0x46, fxx_hz=32_000_000),
        "off_bug_hex": off_bug_bytes.hex(),
        "shl_hex": shl_hex,
    }


def _verify_hvac_and_budget(
    app_raw: bytes, platform_ev: dict[str, Any]
) -> dict[str, Any]:
    hvac_tx_ptr = _a_u32(app_raw, 0x08346F0C)
    hvac_rx_ptr = _a_u32(app_raw, 0x08346F1C)
    if hvac_tx_ptr != 0x09F786E4 or hvac_rx_ptr != 0x09F78748:
        raise ValueError(
            f"unexpected IOM_AC HVAC table pointers: {hex(hvac_tx_ptr)}, {hex(hvac_rx_ptr)}"
        )

    hvac_types: list[dict[str, Any]] = []
    for idx in range(5):
        tx_va = hvac_tx_ptr + idx * 0x14
        rx_va = hvac_rx_ptr + idx * 0x14
        tx_cnt = app_raw[tx_va - APP_BASE]
        rx_cnt = app_raw[rx_va - APP_BASE]
        hvac_types.append(
            {
                "hvac_type": idx,
                "tx_count": tx_cnt,
                "tx_ids": [
                    f"0x{_a_u32(app_raw, tx_va + 4 + i * 4):03x}" for i in range(tx_cnt)
                ],
                "rx_count": rx_cnt,
                "rx_ids": [
                    f"0x{_a_u32(app_raw, rx_va + 4 + i * 4):03x}" for i in range(rx_cnt)
                ],
            }
        )

    mgr_v36_ids = set(
        platform_ev["mgr_can_occupancy"]["budget_summary"]["unique_vcan_rx_ids_v36_gtr"]
    )
    mgr_all_ids = set(
        platform_ev["mgr_can_occupancy"]["budget_summary"][
            "unique_vcan_rx_ids_all_options"
        ]
    )

    budget_by_hvac_type: list[dict[str, Any]] = []
    for ht in hvac_types:
        rx_set = set(ht["rx_ids"])
        v36_union = sorted(mgr_v36_ids | rx_set)
        all_union = sorted(mgr_all_ids | rx_set)
        budget_by_hvac_type.append(
            {
                "hvac_type": ht["hvac_type"],
                "hvac_rx_ids": ht["rx_ids"],
                "v36_gtr_new_ids_from_hvac": sorted(rx_set - mgr_v36_ids),
                "v36_gtr_total_afcan_rx_mbs_used": len(v36_union),
                "v36_gtr_safe_free_afcan_rx_mbs": 31 - len(v36_union),
                "all_options_new_ids_from_hvac": sorted(rx_set - mgr_all_ids),
                "all_options_total_afcan_rx_mbs_used": len(all_union),
                "all_options_safe_free_afcan_rx_mbs": 31 - len(all_union),
            }
        )

    return {
        "app_hvac_tx_table_va": f"0x{hvac_tx_ptr:08x}",
        "app_hvac_rx_table_va": f"0x{hvac_rx_ptr:08x}",
        "hvac_types": hvac_types,
        "mgr_can_v36_gtr_unique_rx_ids_count": len(mgr_v36_ids),
        "mgr_can_all_options_unique_rx_ids_count": len(mgr_all_ids),
        "combined_budget_by_hvac_type": budget_by_hvac_type,
        "v36_gtr_safe_new_id_headroom_range": [
            min(x["v36_gtr_safe_free_afcan_rx_mbs"] for x in budget_by_hvac_type),
            max(x["v36_gtr_safe_free_afcan_rx_mbs"] for x in budget_by_hvac_type),
        ],
        "all_options_safe_new_id_headroom_min": min(
            x["all_options_safe_free_afcan_rx_mbs"] for x in budget_by_hvac_type
        ),
        "impact_on_mfm1": "Sub-CPU AFCAN0 31-slot ceiling (10..12 free new IDs on non-HEV V36 + 0x5245 depending on HVAC type) is stricter than both APP GDIC SCPU (64 software RX groups) and MFM1's 17-ID architectural limit. Reusing an already-registered CAN ID costs 0 additional AFCAN0 MBs because 0x000133b8 deduplicates by ID.",
    }


def build_report(*, record_anchors: bool = False) -> dict[str, Any]:
    sub_meta, sub_raw = load_registered_image(SUBCPU_IMAGE_ID)
    app_meta, app_raw = load_registered_image(OWNED_APP_ID)
    platform_ev = json.loads(PLATFORM_EVIDENCE_PATH.read_text(encoding="utf-8"))

    seg0, container = _verify_container_and_tail(sub_raw)
    sub_anchors = _check_anchors(
        seg0, SUBCPU_BASE, SUBCPU_ANCHORS, record_only=record_anchors
    )
    app_anchors = _check_anchors(
        app_raw, APP_BASE, APP_ANCHORS, record_only=record_anchors
    )
    afcan = _verify_afcan_config(seg0)
    link = _verify_uarta0_and_instructions(seg0, app_raw)
    hvac_budget = _verify_hvac_and_budget(app_raw, platform_ev)

    return {
        "schema_version": 1,
        "inputs": {
            "subcpu_image_id": SUBCPU_IMAGE_ID,
            "subcpu_sha256": sub_meta["sha256"],
            "subcpu_size_bytes": sub_meta["size_bytes"],
            "subcpu_container_version": container["hdr_ver"],
            "subcpu_segment0_tag": container["seg_tag"],
            "subcpu_segment0_file_offset": f"0x{container['seg_off']:x}",
            "subcpu_segment0_size_bytes": container["seg_size"],
            "subcpu_segment0_sha256": container["seg0_sha"],
            "subcpu_runtime_base": f"0x{SUBCPU_BASE:08x}",
            "subcpu_code_end": f"0x{SUBCPU_CODE_END:08x}",
            "subcpu_trailing_be_word": f"0x{container['trailing_be_word']:08x}",
            "subcpu_body_eac_be_sum": f"0x{container['body_sum']:08x}",
            "subcpu_full_eac_be_sum": f"0x{container['eac_be']:08x}",
            "subcpu_tail_version_hex": f"0x{container['tail_ver']:02x}",
            "subcpu_tail_build_date": container["tail_build_date"],
            "owned_app_id": OWNED_APP_ID,
            "owned_app_sha256": app_meta["sha256"],
            "platform_evidence_sha256": sha256_bytes(
                PLATFORM_EVIDENCE_PATH.read_bytes()
            ),
            "provenance_boundary": "VCAN_SUB.BIN v19 is byte-identical across all six acquired European branches (X1E/X2E/X3E); target X2J Sub-CPU version and live occupancy require hardware verification.",
        },
        "mcu_and_bus_topology": {
            "architecture": "Renesas/NEC V850ES (V850:LE:32:default, uPD70F328x/SG2 or FG2 register map)",
            "derived_system_clock_hz": 32_000_000,
            "clock_cross_proof": "fXX = 32 MHz simultaneously yields exact 500.0 kbps on AFCAN0 and 228,571 bps (-0.79% vs APP.BIN /SUBCPU 230,400 bps) on UARTA0.",
            "can_channel_count": afcan["ch_count"],
            "afcan0_bases": {
                "c0gm": f"0x{afcan['c0gm_base']:08x}",
                "c0ctrl": f"0x{afcan['c0ctrl_base']:08x}",
                "c0mb": f"0x{afcan['c0mb_base']:08x}",
                "c0ie": f"0x{afcan['c0ie']:04x}",
                "c0ctrl_init": f"0x{afcan['c0ctrl_init']:02x}",
            },
            "afcan0_bit_timing": afcan["bit_timing"],
            "afcan0_masks": [f"0x{m:08x}" for m in afcan["masks"]],
            "afcan0_message_buffers": {
                "total": afcan["total_mbs"],
                "rx_buffers": {
                    "indices": "0..30",
                    "count": 31,
                    "mconf": "0x89",
                    "mflags": "0x00",
                },
                "tx_buffer": {
                    "index": 31,
                    "addr": "0x03fec4e0",
                    "mconf": "0x01",
                    "mflags": "0x88",
                },
            },
            "uarta0_host_link": {
                "app_device_name": "/SUBCPU",
                "app_baud_literal_va": "0x08856004",
                "app_baud_bps": link["app_scpu_baud"],
                "ua0ctl0": "0xfe (8E1, LSB-first, TXE+RXE+PW)",
                "framing": "DLE/STX (0x10 0x02) + 0x10-stuffed payload + DLE/ETX (0x10 0x03) + XOR BCC + 0xff",
                "timing": link["uarta0_timing"],
            },
            "mmio_audit": MMIO_PERIPHERALS,
        },
        "timing_and_diagnostics": {
            "timer_isr_va": "0x00011118",
            "timer_tick_step_ms": 2,
            "rx_diag_timeout_stage1_ms": 1000,
            "rx_diag_timeout_stage2_total_ms": 2000,
            "tx_diag_timeout_stage1_ms": 1000,
            "tx_diag_timeout_stage2_total_ms": 2000,
            "diag_pool_capacity": 50,
            "busoff_confirmed_timeout_ms": 2000,
            "notice_type_0x32_cycle_unit_ms": 100,
            "hvac_tx_cycle_ms": 100,
            "hvac_rx_diff_timeout_ms": 1000,
            "uart_dle_rx_timeout_ms": 10,
            "connect_ack_timeout_ms": 100,
            "rx_diag_fsm_trace": model_diag_timeout_fsm("rx", [1000, 1000, 1000]),
            "tx_diag_fsm_trace": model_diag_timeout_fsm("tx", [1000, 1000, 1000]),
        },
        "id_width_and_filtering": {
            "allocator_shift_va": "0x000137c4",
            "allocator_shift_bytes_hex": link["shl_hex"],
            "rx_isr_mask_va": "0x00013194",
            "rx_isr_mask": "0x7ff",
            "examples": [
                model_afcan_c0midh_write(0x002),
                model_afcan_c0midh_write(0x59A),
                model_afcan_c0midh_write(0x7FF),
                model_afcan_c0midh_write(0x800),
                model_afcan_c0midh_write(0x1FFF),
                model_afcan_c0midh_write(0x2000),
                model_afcan_c0midh_write(0xFFFF),
            ],
            "conclusion": "AFCAN0 writes C0MIDH = (id_u16 << 2) with exact masks 0x1fffffff while RX ISR masks incoming IDs with & 0x7ff. Only standard 11-bit IDs (0x000..0x7ff) work; 0x800..0x1fff corrupt reserved bits 13..14 and >= 0x2000 toggle IDE=1 (extended 29-bit mode).",
        },
        "rx_slot_capacity_and_bug": {
            "safe_hardware_rx_slots": 31,
            "ram_array_dimensions": {
                "rx_descriptors_gp_minus_0x6e40": {
                    "count": 31,
                    "stride_bytes": 28,
                    "total_bytes": 0x364,
                },
                "rx_count_byte_gp_minus_0x6adc": {
                    "offset": "-0x6adc",
                    "immediately_after_31st_descriptor": True,
                },
                "rx_notice_state_gp_minus_0x6ad8": {
                    "count": 31,
                    "stride_bytes": 8,
                    "total_bytes": 0xF8,
                },
                "rx_cycle_timers_gp_minus_0x69e0": {
                    "count": 31,
                    "stride_bytes": 20,
                    "total_bytes": 0x26C,
                },
                "diag_timers_gp_minus_0x6774": {
                    "count": 50,
                    "stride_bytes": 24,
                    "total_bytes": 0x4B0,
                },
                "periodic_tx_slots_gp_minus_0x61f8": {
                    "count": 10,
                    "stride_bytes": 36,
                    "total_bytes": 0x168,
                },
            },
            "single_id_rx_unregister_command_exists": False,
            "gdic_scpu_close_sends_subcpu_unregister": False,
            "only_rx_clear_mechanism": "Global connect/reset command 0x23 (0x00012dc0) resets all 32 MBs and zeros rx_count=0.",
            "off_by_one_bug": {
                "va": "0x0001370e",
                "bytes_hex": link["off_bug_hex"],
                "instruction": "movea 0x1f, r0, r1; cmp r1, r15; bnh 0x0001371c (allows rx_count <= 31 instead of < 31)",
                "slot_30_model": model_rx_mb_allocator(30),
                "slot_31_corrupting_model": model_rx_mb_allocator(31),
                "slot_32_rejected_model": model_rx_mb_allocator(32),
            },
        },
        "hvac_and_combined_vcan_rx_budget": hvac_budget,
        "protocol_commands": {
            "host_to_subcpu": HOST_TO_SUBCPU_COMMANDS,
            "subcpu_to_host": SUBCPU_TO_HOST_COMMANDS,
        },
        "evidence_anchors": {
            "subcpu_vcan_v19": sub_anchors,
            "x2j92044_app": app_anchors,
        },
    }

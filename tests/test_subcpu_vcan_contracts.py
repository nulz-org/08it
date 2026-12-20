"""Tests for V-CAN Sub-CPU (VCAN_SUB.BIN v19) and APP.BIN GDIC SCPU / HVAC contracts."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import subcpu_vcan_contracts as mod


def test_afcan_bit_timing_and_uarta0_baud_cross_proof() -> None:
    can = mod.decode_afcan_bit_timing(0x00, 0x03, 0x120B, fcan_hz=32_000_000)
    assert can["total_tq_per_bit"] == 16
    assert can["tseg1_tq"] == 12
    assert can["tseg2_tq"] == 3
    assert can["sjw_tq"] == 2
    assert can["sample_point_pct"] == 81.25
    assert can["derived_baud_bps"] == 500_000

    uart = mod.decode_uarta0_baud(0x00, 0x46, fxx_hz=32_000_000)
    assert uart["ua0ctl2_k"] == 70
    assert abs(uart["error_pct"]) < 1.0
    assert uart["target_host_bps"] == 230_400


def test_afcan_c0midh_16bit_id_model() -> None:
    std = mod.model_afcan_c0midh_write(0x59A)
    assert std["c0midh_written"] == "0x1668"
    assert std["ide_bit_15"] == 0
    assert std["reserved_bits_14_13"] == 0
    assert std["classification"] == "valid_standard_11bit"

    max_std = mod.model_afcan_c0midh_write(0x7FF)
    assert max_std["c0midh_written"] == "0x1ffc"
    assert max_std["classification"] == "valid_standard_11bit"

    rsvd = mod.model_afcan_c0midh_write(0x800)
    assert rsvd["c0midh_written"] == "0x2000"
    assert rsvd["reserved_bits_14_13"] == 1
    assert rsvd["ide_bit_15"] == 0
    assert rsvd["rx_isr_masked_id"] == "0x000"
    assert rsvd["classification"] == "overflows_reserved_bits_13_14"

    ext = mod.model_afcan_c0midh_write(0x2000)
    assert ext["c0midh_written"] == "0x8000"
    assert ext["ide_bit_15"] == 1
    assert ext["classification"] == "sets_ide_extended_29bit_corrupted"


def test_two_stage_diag_timeout_fsm_model() -> None:
    rx_events = mod.model_diag_timeout_fsm("rx", [1000, 1000, 1000])
    assert rx_events == [
        {"t_ms": 1000, "cmd": "0x64", "code": "0x34", "next_timer_ms": 1000},
        {"t_ms": 2000, "cmd": "0x64", "code": "0x35", "next_timer_ms": None},
    ]

    tx_events = mod.model_diag_timeout_fsm("tx", [1000, 1000, 1000])
    assert tx_events == [
        {"t_ms": 1000, "cmd": "0x64", "code": "0x31", "next_timer_ms": 1000},
        {"t_ms": 2000, "cmd": "0x64", "code": "0x32", "next_timer_ms": None},
    ]


def test_rx_mb_allocator_off_by_one_boundary() -> None:
    slot30 = mod.model_rx_mb_allocator(30)
    assert slot30["allocated"] is True
    assert slot30["safe"] is True
    assert slot30["afcan_mb_addr"] == "0x03fec4c0"
    assert slot30["ram_record_gp_offset"] == "-0x6af8"

    slot31 = mod.model_rx_mb_allocator(31)
    assert slot31["allocated"] is True
    assert slot31["safe"] is False
    assert slot31["overwrites_tx_mb31"] is True
    assert slot31["corrupts_rx_count_ram"] is True
    assert slot31["afcan_mb_addr"] == "0x03fec4e0"
    assert slot31["ram_record_gp_offset"] == "-0x6adc"

    slot32 = mod.model_rx_mb_allocator(32)
    assert slot32["allocated"] is False
    assert slot32["return_code"] == 0xFF


def test_checked_evidence_report_is_up_to_date_and_consistent() -> None:
    assert mod.DEFAULT_OUT.exists()
    checked = json.loads(mod.DEFAULT_OUT.read_text(encoding="utf-8"))

    topo = checked["mcu_and_bus_topology"]
    assert topo["can_channel_count"] == 1
    assert topo["afcan0_bit_timing"]["derived_baud_bps"] == 500_000
    assert topo["uarta0_host_link"]["app_baud_bps"] == 230_400
    assert topo["mmio_audit"]["has_second_can_channel"] is False
    assert topo["mmio_audit"]["has_gpio_buttons_or_pkb_or_buzzer"] is False

    cap = checked["rx_slot_capacity_and_bug"]
    assert cap["safe_hardware_rx_slots"] == 31
    assert cap["single_id_rx_unregister_command_exists"] is False
    assert cap["gdic_scpu_close_sends_subcpu_unregister"] is False

    budget = checked["hvac_and_combined_vcan_rx_budget"]
    assert len(budget["hvac_types"]) == 5
    assert budget["v36_gtr_safe_new_id_headroom_range"] == [10, 12]
    assert budget["all_options_safe_new_id_headroom_min"] == 3


def test_checked_evidence_report_matches_live_regeneration() -> None:
    checked = json.loads(mod.DEFAULT_OUT.read_text(encoding="utf-8"))
    try:
        regenerated = mod.build_report()
    except FileNotFoundError:
        pytest.skip("local firmware images not present in work/")
    assert checked == regenerated

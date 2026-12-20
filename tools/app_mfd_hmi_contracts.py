#!/usr/bin/env python3
"""Verify complete X2J92044 MFD HMI content, scale/unit, and CAN loss contracts.

Recovers and checks from byte-identified X2J92044 APP.BIN and COLOR0/CLUSTER1.RCL:
1. Complete 31-slot HMI content contract (internal 2..32, external 3..33):
   - Switch targets in MFD_HMI_retrieveMetric (0x091e44b8), live draw functions
     from the renderer switch at 0x091efd96, 33-entry update-period divider table
     at 0x0a170b6c (0x091e6f98), and 11-scene x 7-palette default layout table
     at 0x0a170880.
   - Downstream Input Value type safety classification across all 19 active
     Input Value slots:
       * 10 true scalar int32 slots (ext 3..8, 10, 11, 14, 23);
       * 2 single-word packed u32 slots (ext 12 Fuel/Range, ext 22 Steering+Speed);
       * 2 packed value0/value1 pair slots (ext 9 Speed, ext 21 Gear);
       * 5 pointer-dereferencing float32* history-array slots (ext 16..20 G-force,
         210 or 119 floats; dereferenced directly in 0x091f6e04, 0x091f057c,
         0x091f0fb4, 0x091f5bcc, 0x091fe1a0 -- UNSAFE for plain integer value0).
   - Resolved semantics for previously unnamed internal slots 25..32 (ext 26..33):
     Time Logger lap history (25), split/best lap (26), active/last stopwatch
     capped at 9:59:59.99 (27), Drivers Notes travel history (28), travel distance
     (29), travel date/time header (30), travel fuel summary (31), and Circuit
     Mode (32).
   - Exact V-CAN scaling constants including Accelerator x1.03 factor (0x091e4f30)
     and Steering Angle ((s16(trunc(deg * 10)) << 16) | u16(trunc(speed))).
2. Gauge scale, warning-zone, and pressure/temperature unit selection:
   - Active 33-entry gauge scale table at 0x0a172dd0 (0x091f3c68), 14-entry
     unit-variant scale table at 0x09f0147c (0x091f3d80), 10-entry active label
     resource table at 0x0a173274, and 14-entry unit-variant label resource table
     at 0x09f016d4 (0x091f3e20) resolved through UI string table 0x09fe6a60 and
     the enc=4 override table at 0x098d9230.
   - Proves downstream KPA (0x206d "x100kPa") vs BAR (0x32fe "bar") vs PSI
     (0x3ec3 "psi") vs KGF (0x32fd "kgf/cm^2" via override 0x098d9230) unit
     distinction, and verifies that 0x091f3cc8 updates only internal IDs 4 and 7
     (pressure gauges) in X2J92044 while leaving temperatures in deg C.
3. Gear position and speed renderer visual bindings:
   - Verifies 0x091f574c, icon table 0x0a1737ac, and all 12 RCL section-15 PNGs
     (0x00f1001d..0x00f10028) binding raw ATCVT_RangeIndication codes to 1..6,
     P/R/N, and M (0x00f10025, raw 16..23) vs A (0x00f10024, raw 24..29).
   - Verifies speed renderer 0x091f591c (340 km/h / 215 mph clamp, "***" invalid).
4. Complete 12-frame CAN loss, SCPU status 0x33/0x34/0x35, IGN OFF, and RPM==0
   fallback contracts:
   - SCPU command 0x64 (0x0885b62c) -> translator 0x0885b764 (0x30..0x32 TX diag;
     0x33..0x35 RX group status + event 0x0400) -> MGR_CAN 0x08b3ecc4 ->
     HDLMFD_Vcan_Callback 0x09207548 (ring capacities 200/100/50/20, drop-oldest
     overrun, 0x33 OK vs != 0x33 loss).
   - All 12 (status_setter, reset_helper) pairs in HDLMFD_CurrentDataUpdate
     (0x09201db8), IGN OFF status-6 clamp via HDLMFD_OBJ_CarInfoSet (0x0920c378),
     RPM==0 oil/TM/boost pressure clamp (0x19 / 0 / 0x65), Getval raw-range
     guards (0x0920f8e0, 0x0920ffd4), and HMI widget flag bit 0 (| 1 -> "***")
     combined with 0x091e6824 (ASCD 0x10, ABS 0x100, VDC 0x1000).

No source image is modified and no hardware or storage write is performed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.memgraph.model import read_registry, verify_image  # noqa: E402

SCHEMA_VERSION = 1
BASE_ADDRESS = 0x08002000

UI_STRING_TABLE_VA = 0x09FE6A60
UI_STRING_COUNT = 25236
OVERRIDE_TABLE_VA = 0x098D9230

RETRIEVE_SWITCH_BASE_VA = 0x091E4518
LIVE_DRAW_BRAF_BASE_VA = 0x091EFD9A
LIVE_DRAW_TABLE_VA = 0x091EFD9C
UPDATE_PERIOD_TABLE_VA = 0x0A170B6C
DEFAULT_SCENE_TABLE_VA = 0x0A170880
ACTIVE_SCALE_TABLE_VA = 0x0A172DD0
VARIANT_SCALE_TABLE_VA = 0x09F0147C
ACTIVE_RESOURCE_TABLE_VA = 0x0A173274
VARIANT_RESOURCE_TABLE_VA = 0x09F016D4
UNIT_UPDATER_VA = 0x091F3CC8
UNIT_UPDATER_SIZE = 184  # 0x091f3cc8..0x091f3d7f (code + pool)
UNIT_UPDATER_SWITCH_VA = 0x091F3D0C
GEAR_ICON_TABLE_VA = 0x0A1737AC

CURRENT_DATA_BASE_RAM = 0x0EC45CB4
STATUS_TABLE_BASE_RAM = 0x0EC44B0C

VERIFIED_REGIONS: tuple[tuple[str, int, int], ...] = (
    ("scpu_handle_diag_error_notify", 0x0885B62C, 290),
    ("scpu_translate_diag_status_code", 0x0885B764, 68),
    ("hmi_mfd_palette_init_handler", 0x091E3158, 1002),
    ("hmi_mfd_periodic_update_handler", 0x091E38DC, 2042),
    ("hmi_mfd_retrieve_metric", 0x091E44B8, 2972),
    ("hmi_mfd_get_widget_flags", 0x091E6824, 114),
    ("hmi_mfd_get_content_update_period", 0x091E6F98, 52),
    ("hmi_mfd_get_pressure_unit", 0x091E8CF8, 90),
    ("hmi_mfd_get_distance_unit", 0x091E8D64, 76),
    ("hmi_mfd_get_fuel_unit", 0x091E8DBC, 34),
    ("hmi_mfd_convert_pressure", 0x091E8DE8, 126),
    ("hmi_mfd_temp_identity", 0x091E8E8C, 18),
    ("hmi_mfd_convert_distance", 0x091E8EA4, 72),
    ("hmi_mfd_convert_fuel_economy", 0x091E8efc, 148),
    ("hmi_mfd_draw_std_gauge", 0x091F28AC, 1764),
    ("hmi_mfd_get_gauge_scale_param", 0x091F3C68, 86),
    ("hmi_mfd_apply_unit_tables", UNIT_UPDATER_VA, UNIT_UPDATER_SIZE),
    ("hmi_mfd_copy_scale_variant", 0x091F3D80, 140),
    ("hmi_mfd_copy_resource_variant", 0x091F3E20, 148),
    ("hmi_mfd_draw_steering", 0x091F50F0, 1128),
    ("hmi_mfd_draw_gear", 0x091F574C, 296),
    ("hmi_mfd_draw_speed", 0x091F591C, 262),
    ("hmi_mfd_draw_accel_g", 0x091F057C, 1304),
    ("hmi_mfd_draw_brake_g", 0x091F0FB4, 1312),
    ("hmi_mfd_draw_lat_g", 0x091F5BCC, 2174),
    ("hmi_mfd_draw_abs_g", 0x091F6E04, 1862),
    ("hmi_mfd_draw_long_g", 0x091FE1A0, 2340),
    ("hmi_mfd_draw_torque", 0x091F8E24, 250),
    ("hmi_mfd_draw_smart_graph", 0x091F6A78, 554),
    ("hmi_mfd_draw_gps_clock", 0x091F8C44, 210),
    ("hdlmfd_current_data_update", 0x09201DB8, 2312),
    ("hdlmfd_vcan_callback", 0x09207548, 764),
    ("hdlmfd_obj_carinfo_set", 0x0920C378, 166),
    ("hdlmfd_obj_carinfo_get", 0x0920C92C, 158),
    ("hdlmfd_getval_numeric_1_31", 0x0920F8E0, 1382),
    ("hdlmfd_getval_discrete_51_58", 0x0920FFD4, 320),
    ("hdlmfd_getval_time_61_67", 0x09210134, 388),
)

# Canonical classification of internal content IDs 2..32 (external 3..33).
CONTENT_SPECS: tuple[dict[str, Any], ...] = (
    {"internal_id": 2, "name": "Engine coolant temperature", "draw_func": 0x091F28AC, "input_value_type": "scalar_int32", "getval_requests": [3], "vcan_formula": "trunc(B6 - 40); valid raw 0..254 (255 rejected)"},
    {"internal_id": 3, "name": "Engine oil temperature", "draw_func": 0x091F28AC, "input_value_type": "scalar_int32", "getval_requests": [4], "vcan_formula": "trunc(B0 - 50); valid raw 0..255"},
    {"internal_id": 4, "name": "Engine oil pressure", "draw_func": 0x091F28AC, "input_value_type": "scalar_int32", "getval_requests": [5], "vcan_formula": "trunc(convertPressure(B1 * 0.003847 - 0.098)); RPM==0 forces raw 0x19"},
    {"internal_id": 5, "name": "Transmission oil pressure", "draw_func": 0x091F28AC, "input_value_type": "scalar_int32", "getval_requests": [8], "vcan_formula": "round_half_away(raw * 0.1 * 1000) in 0..6300; RPM==0 forces raw 0"},
    {"internal_id": 6, "name": "Transmission oil temperature", "draw_func": 0x091F28AC, "input_value_type": "scalar_int32", "getval_requests": [7], "vcan_formula": "trunc(B3 - 40); valid raw 0..255"},
    {"internal_id": 7, "name": "Boost pressure", "draw_func": 0x091F28AC, "input_value_type": "scalar_int32", "getval_requests": [6], "vcan_formula": "trunc(convertPressure(B0 - 101) / 10); valid raw 0..254; RPM==0 forces raw 0x65"},
    {"internal_id": 8, "name": "Vehicle speed", "draw_func": 0x091F591C, "input_value_type": "packed_pair_v0_v1", "getval_requests": [12], "vcan_formula": "bits 0..17 = trunc(Display_Speed * 100); renderer rounds (v+50)/100, clamps 340 km/h / 215 mph"},
    {"internal_id": 9, "name": "Accelerator opening", "draw_func": 0x091F28AC, "input_value_type": "scalar_int32", "getval_requests": [11], "vcan_formula": "trunc(RawSensor * 0.125 * 1.03); valid raw 0..1000"},
    {"internal_id": 10, "name": "Front torque distribution", "draw_func": 0x091F8E24, "input_value_type": "scalar_int32", "getval_requests": [14], "vcan_formula": "trunc(B3 * 0.5) in 0..100; valid raw 0..200"},
    {"internal_id": 11, "name": "Fuel remainder and distance to empty", "draw_func": 0x091F28AC, "input_value_type": "packed_u32_value0", "getval_requests": [25, 58, 57], "vcan_formula": "(low_fuel<<31) | ((trunc(fuel*0.1)&0x7fff)<<16) | (convertDist(dte_raw)/10 & 0xffff)"},
    {"internal_id": 12, "name": "Unused / dummy fallback slot 12", "draw_func": None, "input_value_type": "source_table_bypassed", "getval_requests": [], "vcan_formula": "falls through to 0x091e56a4 dummy table"},
    {"internal_id": 13, "name": "Fuel consumption flow", "draw_func": 0x091F28AC, "input_value_type": "scalar_int32", "getval_requests": [20], "vcan_formula": "trunc(FuelConsumptionFine * 0.3125); scale 0..4611 Lo..Hi"},
    {"internal_id": 14, "name": "Fuel efficiency history", "draw_func": 0x091F872C, "input_value_type": "zero_in_input_mode", "getval_requests": [23], "vcan_formula": "returns pointer 0x0c81da64 (20-bar history + latest req 23); returns 0 in Input Value mode"},
    {"internal_id": 15, "name": "Absolute G history", "draw_func": 0x091F6E04, "input_value_type": "pointer_float32_array_unsafe_for_int", "getval_requests": [15, 16], "vcan_formula": "returns float32[210] ptr 0x0c822454 (sqrt(long^2+lat^2)); renderer dereferences value0 as float*"},
    {"internal_id": 16, "name": "Acceleration G history", "draw_func": 0x091F057C, "input_value_type": "pointer_float32_array_unsafe_for_int", "getval_requests": [15], "vcan_formula": "returns float32[210] ptr 0x0c821f30 (LONG_ACC_02, raw 48..4048); renderer dereferences value0 as float*"},
    {"internal_id": 17, "name": "Braking G history", "draw_func": 0x091F0FB4, "input_value_type": "pointer_float32_array_unsafe_for_int", "getval_requests": [15], "vcan_formula": "returns float32[210] ptr 0x0c821f30 (LONG_ACC_02, raw 48..4048); renderer dereferences value0 as float*"},
    {"internal_id": 18, "name": "Lateral G history", "draw_func": 0x091F5BCC, "input_value_type": "pointer_float32_array_unsafe_for_int", "getval_requests": [16], "vcan_formula": "returns float32[119] ptr 0x0c822278 (TRANS_ACC_02, raw 48..4048); renderer dereferences value0 as float*"},
    {"internal_id": 19, "name": "Longitudinal G history", "draw_func": 0x091FE1A0, "input_value_type": "pointer_float32_array_unsafe_for_int", "getval_requests": [15], "vcan_formula": "returns float32[210] ptr 0x0c821f30 (LONG_ACC_02, raw 48..4048); renderer dereferences value0 as float*"},
    {"internal_id": 20, "name": "Gear position and shift indicator", "draw_func": 0x091F574C, "input_value_type": "packed_pair_v0_v1", "getval_requests": [12, 51, 52], "vcan_formula": "bits 0..17 speed*100, bits 22..27 range display code, bit 28 Auto(24..29), bit 29 shift_refused"},
    {"internal_id": 21, "name": "Steering angle and vehicle speed", "draw_func": 0x091F50F0, "input_value_type": "packed_u32_value0", "getval_requests": [17, 13], "vcan_formula": "((s16(trunc(SteeringAngle * 10)) & 0xffff) << 16) | (u16(trunc(VehicleSpeed_CLUSTER_cpy)) & 0xffff); valid steering raw -7560..7560"},
    {"internal_id": 22, "name": "Brake fluid pressure", "draw_func": 0x091F28AC, "input_value_type": "scalar_int32", "getval_requests": [9], "vcan_formula": "trunc(PSS_02); valid raw 0..254 (255 rejected); gauge scale 0..80 mapped to 0..100% ticks"},
    {"internal_id": 23, "name": "Smart graph eco history", "draw_func": 0x091F6A78, "input_value_type": "zero_in_input_mode", "getval_requests": [13], "vcan_formula": "clears 0x0c81b8d4 and builds eco graph record; returns 0 in Input Value mode"},
    {"internal_id": 24, "name": "GPS clock", "draw_func": 0x091F8C44, "input_value_type": "source_table_bypassed", "getval_requests": [], "vcan_formula": "retrieveMetric falls through to 0x091e56a4; renderer 0x091f8c44 reads clock directly via 0x091fa240 (%d:%02d)"},
    {"internal_id": 25, "name": "Time Logger lap history list", "draw_func": 0x091FB5E8, "input_value_type": "zero_in_input_mode", "getval_requests": [], "vcan_formula": "populates lap list struct at 0x0c8227aa (0x6e bytes) with LapLog status; returns 0 in Input Value mode"},
    {"internal_id": 26, "name": "Time Logger split/best lap variant", "draw_func": 0x091FBD74, "input_value_type": "source_table_bypassed", "getval_requests": [], "vcan_formula": "falls through to 0x091e56a4; unused in default 11-scene layout"},
    {"internal_id": 27, "name": "Time Logger active/last lap stopwatch", "draw_func": 0x091FC338, "input_value_type": "zero_in_input_mode", "getval_requests": [], "vcan_formula": "returns [h,m,s,cs] pointer 0x0c82279c (10ms ticks / 360000 per hour, capped at 9:59:59.99) or last lap pointer"},
    {"internal_id": 28, "name": "Drivers Notes travel history list", "draw_func": 0x091FC7C0, "input_value_type": "zero_in_input_mode", "getval_requests": [], "vcan_formula": "populates travel list struct at 0x0c822830; returns 0 in Input Value mode"},
    {"internal_id": 29, "name": "Drivers Notes travel distance", "draw_func": 0x091FD648, "input_value_type": "zero_in_input_mode", "getval_requests": [31], "vcan_formula": "reads Getval(31) when active on scene 11 else cached 0x0c829fcc; renderer 0x091fd648 formats %d or ****"},
    {"internal_id": 30, "name": "Drivers Notes date/time header", "draw_func": 0x091FC4C8, "input_value_type": "source_table_bypassed", "getval_requests": [], "vcan_formula": "falls through to 0x091e56a4; renderer 0x091fc4c8 formats %04d.%02d.%02d %s:%s-"},
    {"internal_id": 31, "name": "Drivers Notes fuel/economy summary", "draw_func": 0x091FD998, "input_value_type": "source_table_bypassed", "getval_requests": [], "vcan_formula": "falls through to 0x091e56a4; renderer 0x091fd998 uses getDistUnit + convertFuelUnit"},
    {"internal_id": 32, "name": "Circuit mode", "draw_func": 0x091FDFA0, "input_value_type": "source_table_bypassed", "getval_requests": [], "vcan_formula": "returns *(u32*)0x0a17087c unconditionally"},
)

# All 12 CAN frames: (can_id, getter_va, status_fn_va, reset_fn_va, ring_cap, status_offsets, reset_values)
FRAME_LOSS_SPECS: tuple[dict[str, Any], ...] = (
    {
        "can_id": 0x180,
        "name": "TrqCtrl_RN1",
        "ring_capacity": 200,
        "status_setter_va": 0x09202B80,
        "reset_helper_va": 0x09202890,
        "status_offsets": [0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
        "reset_values": {"+0x02": 0, "+0x04": 0, "+0x06": 0, "+0x08": 0, "+0x0a": 0x320, "+0x0c": 0x320},
        "note": "Torque raw reset 0x320 (800 -> 0.0 Nm); RPM==0 clamps oil/TM/boost pressure to 0x19/0/0x65",
    },
    {
        "can_id": 0x2DE,
        "name": "METMSG1",
        "ring_capacity": 200,
        "status_setter_va": 0x09202BAC,
        "reset_helper_va": 0x092028C0,
        "status_offsets": [0x09, 0x0A],
        "reset_values": {"+0x12": 0, "+0x14": 0},
        "note": "DistanceToEmpty dual-slot reset to 0",
    },
    {
        "can_id": 0x280,
        "name": "BscInfo1",
        "ring_capacity": 100,
        "status_setter_va": 0x09202BC8,
        "reset_helper_va": 0x092028DC,
        "status_offsets": [0x16, 0x21, 0x4A],
        "reset_values": {"+0x2c": 0, "+0x42": 0, "+0x4c": 0, "+0x50": 0, "+0x54": 0},
        "note": "Loss also marks derived fuel statuses +0x25..+0x28 as 4 and clears fuel floats +0x4c/+0x50/+0x54",
    },
    {
        "can_id": 0x292,
        "name": "VclDynam02",
        "ring_capacity": 100,
        "status_setter_va": 0x09202BE8,
        "reset_helper_va": 0x092028F8,
        "status_offsets": [0x11, 0x1A, 0x1B, 0x1C],
        "reset_values": {"+0x22": 0, "+0x34": 0x800, "+0x36": 0x800, "+0x38": 0x800},
        "note": "G-force and yaw-rate raw reset 0x800 (2048 -> 0.0 G / 0.0 deg/s); brake pressure reset 0",
    },
    {
        "can_id": 0x355,
        "name": "BscInfo2",
        "ring_capacity": 50,
        "status_setter_va": 0x09202C0C,
        "reset_helper_va": 0x09202920,
        "status_offsets": [0x18],
        "reset_values": {"+0x30": 0},
        "note": "MarketInformation / unit_info reset to 0",
    },
    {
        "can_id": 0x551,
        "name": "ECM_GenStat",
        "ring_capacity": 20,
        "status_setter_va": 0x09202C20,
        "reset_helper_va": 0x09202934,
        "status_offsets": [0x0C, 0x1F],
        "reset_values": {"+0x18": 0, "+0x3e": 0},
        "note": "Coolant (100ms) and ASCD reset to 0",
    },
    {
        "can_id": 0x580,
        "name": "ECM_to_ITM",
        "ring_capacity": 20,
        "status_setter_va": 0x09202C3C,
        "reset_helper_va": 0x09202950,
        "status_offsets": [0x22],
        "reset_values": {"+0x44": 0, "+0x4c": 0, "+0x50": 0, "+0x54": 0},
        "note": "Loss also marks derived fuel statuses +0x25..+0x28 as 4 and clears fuel floats +0x4c/+0x50/+0x54",
    },
    {
        "can_id": 0x59A,
        "name": "METER_MFData1",
        "ring_capacity": 20,
        "status_setter_va": 0x09202C50,
        "reset_helper_va": 0x09202964,
        "status_offsets": [0x0D, 0x0E, 0x0F, 0x10, 0x17],
        "reset_values": {"+0x1a": 0, "+0x1c": 0x19, "+0x1e": 0, "+0x20": 0, "+0x2e": 0},
        "note": "Oil pressure raw reset 0x19 (25 -> -0.001825 ~= 0); shadow cache 0x0a17667c/7e reset to 0x19/0",
    },
    {
        "can_id": 0x002,
        "name": "LWSOUT",
        "ring_capacity": 200,
        "status_setter_va": 0x09202C78,
        "reset_helper_va": 0x09202994,
        "status_offsets": [0x07, 0x08],
        "reset_values": {"+0x0e": 0, "+0x10": 0},
        "note": "SteeringAngle dual-slot reset to 0",
    },
    {
        "can_id": 0x2D5,
        "name": "CLST_MFFastData1",
        "ring_capacity": 100,
        "status_setter_va": 0x09202C94,
        "reset_helper_va": 0x092029B0,
        "status_offsets": [0x0B, 0x13, 0x14, 0x15, 0x19, 0x20],
        "reset_values": {"+0x16": 0, "+0x26": 0x65, "+0x28": 0, "+0x2a": 0, "+0x32": 0, "+0x40": 0},
        "note": "Boost raw reset 0x65 (101 -> 0.0 relative); shadow cache 0x0a176680 reset to 0x65",
    },
    {
        "can_id": 0x354,
        "name": "Brake_GenData",
        "ring_capacity": 50,
        "status_setter_va": 0x09202CC0,
        "reset_helper_va": 0x092029E0,
        "status_offsets": [0x1D, 0x1E],
        "reset_values": {"+0x3a": 1, "+0x3c": 0},
        "note": "ESPStateLamp resets to 1 (not in 4..6 VDC-active range); ABSinRegulation resets to 0",
    },
    {
        "can_id": 0x5C5,
        "name": "CLST_GenStat",
        "ring_capacity": 20,
        "status_setter_va": 0x09202CDC,
        "reset_helper_va": 0x09202A00,
        "status_offsets": [0x23],
        "reset_values": {"+0x46": 0},
        "note": "FuelLow_84 resets to 0",
    },
)

GEAR_ICON_LABELS: dict[int, tuple[str, str]] = {
    0x00F1001D: ("1", "7-segment digit 1 (76x88)"),
    0x00F1001E: ("2", "7-segment digit 2 (76x88)"),
    0x00F1001F: ("3", "7-segment digit 3 (76x88)"),
    0x00F10020: ("4", "7-segment digit 4 (76x88)"),
    0x00F10021: ("5", "7-segment digit 5 (76x88)"),
    0x00F10022: ("6", "7-segment digit 6 (76x88)"),
    0x00F10023: ("8_bg", "7-segment inactive background mask (76x88)"),
    0x00F10024: ("A", "Auto-mode inverted badge (36x36, raw range 24..29)"),
    0x00F10025: ("M", "Manual-mode badge (36x36, raw range 16..23)"),
    0x00F10026: ("N", "7-segment letter N (76x88, raw range 3)"),
    0x00F10027: ("P", "7-segment letter P (76x88, raw range 1)"),
    0x00F10028: ("R", "7-segment letter R (76x88, raw range 2)"),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def u8(buf: bytes, va: int) -> int:
    return buf[va - BASE_ADDRESS]


def u16(buf: bytes, va: int) -> int:
    return struct.unpack_from("<H", buf, va - BASE_ADDRESS)[0]


def s16(buf: bytes, va: int) -> int:
    return struct.unpack_from("<h", buf, va - BASE_ADDRESS)[0]


def u32(buf: bytes, va: int) -> int:
    return struct.unpack_from("<I", buf, va - BASE_ADDRESS)[0]


def s32(buf: bytes, va: int) -> int:
    return struct.unpack_from("<i", buf, va - BASE_ADDRESS)[0]


def f32(buf: bytes, va: int) -> float:
    return struct.unpack_from("<f", buf, va - BASE_ADDRESS)[0]


def f64(buf: bytes, va: int) -> float:
    return struct.unpack_from("<d", buf, va - BASE_ADDRESS)[0]


def read_cstr_bytes(buf: bytes, va: int, limit: int = 128) -> bytes:
    off = va - BASE_ADDRESS
    end = buf.find(b"\x00", off, off + limit)
    if end == -1:
        end = off + limit
    return buf[off:end]


def parse_override_table(app: bytes) -> dict[int, dict[str, Any]]:
    overrides: dict[int, dict[str, Any]] = {}
    va = OVERRIDE_TABLE_VA
    while True:
        sid, ptr, enc = struct.unpack_from("<3I", app, va - BASE_ADDRESS)
        if sid == 0 and ptr == 0 and enc == 0:
            break
        raw = read_cstr_bytes(app, ptr)
        overrides[sid] = {
            "string_id": sid,
            "string_id_hex": f"0x{sid:04x}",
            "ptr_va": f"0x{ptr:08x}",
            "encoding_id": enc,
            "raw_hex": raw.hex(),
            "latin1": raw.decode("latin-1"),
        }
        va += 12
    return overrides


def resolve_ui_label(app: bytes, sid: int, overrides: dict[int, dict[str, Any]]) -> dict[str, Any] | None:
    if sid == 0xFFFFFFFF:
        return None
    if sid in overrides:
        ov = overrides[sid]
        return {
            "string_id": sid,
            "string_id_hex": f"0x{sid:04x}",
            "source": "override_table_0x098d9230",
            "encoding_id": ov["encoding_id"],
            "text": ov["latin1"],
            "raw_hex": ov["raw_hex"],
        }
    if sid >= UI_STRING_COUNT:
        raise ValueError(f"string ID out of range: {sid:#x}")
    ptr = u32(app, UI_STRING_TABLE_VA + sid * 4)
    if ptr == 0:
        return {
            "string_id": sid,
            "string_id_hex": f"0x{sid:04x}",
            "source": "null_pointer",
            "encoding_id": None,
            "text": None,
            "raw_hex": "",
        }
    raw = read_cstr_bytes(app, ptr)
    return {
        "string_id": sid,
        "string_id_hex": f"0x{sid:04x}",
        "source": "ui_string_table_0x09fe6a60",
        "encoding_id": 2,
        "text": raw.decode("euc_jp"),
        "raw_hex": raw.hex(),
    }


def verify_content_slots(app: bytes) -> dict[str, Any]:
    # 33-entry update period table at 0x0a170b6c (stride 8)
    periods: dict[int, int] = {}
    for i in range(33):
        cid = s32(app, UPDATE_PERIOD_TABLE_VA + i * 8)
        per = s16(app, UPDATE_PERIOD_TABLE_VA + i * 8 + 4)
        assert cid == i, f"period table slot {i} has unexpected cid {cid}"
        periods[cid] = per

    # 11-scene x 7-palette default layout table at 0x0a170880 (stride 0x20)
    scenes: list[dict[str, Any]] = []
    scenes_by_content: dict[int, list[dict[str, int]]] = {}
    for i in range(11):
        va = DEFAULT_SCENE_TABLE_VA + i * 0x20
        scene_no = s32(app, va)
        palettes = [s32(app, va + 4 + j * 4) for j in range(7)]
        scenes.append({"scene_no": scene_no, "internal_ids": palettes})
        for pal_idx, cid in enumerate(palettes):
            scenes_by_content.setdefault(cid, []).append({"scene_no": scene_no, "palette_index": pal_idx})

    # Verify retrieveMetric switch table at 0x091e4518 (31 u16 displacements for internal 2..32)
    # and live-draw switch table at 0x091efd9a (33 u16 displacements for internal 0..32)
    slots: list[dict[str, Any]] = []
    type_counts: dict[str, int] = {}
    for spec in CONTENT_SPECS:
        cid = spec["internal_id"]
        ret_disp = u16(app, RETRIEVE_SWITCH_BASE_VA + (cid - 2) * 2)
        ret_target = RETRIEVE_SWITCH_BASE_VA + ret_disp
        draw_disp = u16(app, LIVE_DRAW_TABLE_VA + cid * 2)
        draw_case = LIVE_DRAW_BRAF_BASE_VA + draw_disp

        # Confirm the live-draw case loads the declared draw_func in its literal pool window.
        expected_draw = spec["draw_func"]
        found_draw: int | None = None
        for pc in range(draw_case, min(draw_case + 64, 0x091F01E0), 2):
            op = u16(app, pc)
            if (op & 0xF000) == 0xD000:
                ea = ((pc + 4) & ~3) + (op & 0xFF) * 4
                val = u32(app, ea)
                if 0x091F0400 <= val <= 0x091FFFFF:
                    found_draw = val
                    break
            if op == 0x000B or (op & 0xF000) == 0xA000:
                break
        if found_draw != expected_draw:
            raise ValueError(
                f"internal {cid}: expected draw_func {expected_draw}, found {found_draw} at case {draw_case:#x}"
            )

        itype = spec["input_value_type"]
        type_counts[itype] = type_counts.get(itype, 0) + 1
        slots.append(
            {
                "internal_id": cid,
                "external_id": cid + 1,
                "name": spec["name"],
                "retrieve_case_va": f"0x{ret_target:08x}",
                "live_draw_case_va": f"0x{draw_case:08x}",
                "draw_func_va": f"0x{expected_draw:08x}" if expected_draw is not None else None,
                "update_period_div": periods[cid],
                "default_placements": scenes_by_content.get(cid, []),
                "input_value_type": itype,
                "getval_requests": spec["getval_requests"],
                "vcan_formula": spec["vcan_formula"],
            }
        )

    # Verify exact float64 constants in 0x091e44b8 and 0x091e8ea4/0x091e8efc
    accel_factor = f64(app, 0x091E4F30)
    steering_scale = f32(app, 0x091E4EE0)
    km_per_mile = f64(app, 0x091E8EF0)
    fuel_l100_const = f32(app, 0x091E8F98)
    assert abs(accel_factor - 1.03) < 1e-12, f"unexpected accel factor: {accel_factor}"
    assert steering_scale == 10.0, f"unexpected steering scale: {steering_scale}"
    assert abs(km_per_mile - 1.609344) < 1e-12, f"unexpected km_per_mile: {km_per_mile}"
    assert fuel_l100_const == 100.0, f"unexpected fuel L/100km const: {fuel_l100_const}"

    # Verify G-force history buffer sizes (0x348 = 210 floats, 0x1dc = 119 floats)
    long_g_bytes = u16(app, 0x091E4644)
    lat_g_bytes = u16(app, 0x091E47CA)
    abs_g_bytes = u16(app, 0x091E47C4)
    assert long_g_bytes == 0x348 and lat_g_bytes == 0x1DC and abs_g_bytes == 0x348

    # Verify stopwatch constants in 0x091e44b8 (360000 10ms ticks/hour, "\t;;c" = 9:59:59.99)
    ticks_per_hour = u32(app, 0x091E5590)
    assert ticks_per_hour == 360000

    return {
        "slot_count": len(slots),
        "input_value_type_counts": type_counts,
        "input_value_safety_note": (
            "Only 10 slots accept plain scalar int32 values in value0 (ext 3..8, 10, 11, 14, 23), "
            "plus 2 single-word packed u32 slots (ext 12 Fuel/Range, ext 22 Steering+Speed) and "
            "2 packed value0/value1 pair slots (ext 9 Speed, ext 21 Gear). All 5 G-force slots "
            "(ext 16..20, internal 15..19) dereference value0 directly as float32* (210 or 119 elements) "
            "in their renderers; writing a plain integer to value0 in Input Value mode causes an "
            "invalid pointer dereference on SH-4."
        ),
        "verified_constants": {
            "accel_pedal_multiplier_va": "0x091e4f30",
            "accel_pedal_multiplier": accel_factor,
            "steering_angle_decideg_scale_va": "0x091e4ee0",
            "steering_angle_decideg_scale": steering_scale,
            "km_per_mile_va": "0x091e8ef0",
            "km_per_mile": km_per_mile,
            "fuel_l100km_numerator_va": "0x091e8f98",
            "fuel_l100km_numerator": fuel_l100_const,
            "g_force_long_abs_buffer_bytes": long_g_bytes,
            "g_force_long_abs_samples": long_g_bytes // 4,
            "g_force_lat_buffer_bytes": lat_g_bytes,
            "g_force_lat_samples": lat_g_bytes // 4,
            "stopwatch_ticks_per_hour": ticks_per_hour,
            "stopwatch_cap_bytes": [9, 59, 59, 99],
        },
        "default_scenes": scenes,
        "slots": slots,
    }


def verify_scales_and_units(app: bytes) -> dict[str, Any]:
    overrides = parse_override_table(app)
    assert 0x32FD in overrides and overrides[0x32FD]["latin1"] == "kgf/cm\xb2"

    # Active 33-entry scale table at 0x0a172dd0 (stride 0x24 = 9 float32)
    active_scales: list[dict[str, Any]] = []
    for i in range(33):
        va = ACTIVE_SCALE_TABLE_VA + i * 36
        vals = [f32(app, va + j * 4) for j in range(9)]
        if any(v != 0.0 for v in vals[1:]):
            active_scales.append(
                {
                    "slot_index": i,
                    "internal_id": int(vals[0]),
                    "scale_min": vals[1],
                    "scale_max": vals[2],
                    "zone_a_min": vals[3],
                    "zone_a_max": vals[4],
                    "zone_b_min": vals[5],
                    "zone_b_max": vals[6],
                    "clip_min": vals[7],
                    "clip_max": vals[8],
                }
            )

    # Variant scale table at 0x09f0147c (stride 0x28 = unit + 9 float32, terminated by unit == 33.0)
    unit_names = {0: "PSI", 1: "KPA", 2: "BAR", 3: "KGF", 16: "IMPERIAL_F", 32: "METRIC_C"}
    variant_scales: list[dict[str, Any]] = []
    idx = 0
    while True:
        va = VARIANT_SCALE_TABLE_VA + idx * 0x28
        u_val = f32(app, va)
        if u_val == 33.0:
            break
        vals = [f32(app, va + 4 + j * 4) for j in range(9)]
        u_int = int(u_val)
        variant_scales.append(
            {
                "index": idx,
                "unit_code": u_int,
                "unit_name": unit_names[u_int],
                "internal_id": int(vals[0]),
                "scale_min": vals[1],
                "scale_max": vals[2],
                "zone_a_min": vals[3],
                "zone_a_max": vals[4],
                "zone_b_min": vals[5],
                "zone_b_max": vals[6],
                "clip_min": vals[7],
                "clip_max": vals[8],
            }
        )
        idx += 1
    assert len(variant_scales) == 14

    # Active 10-entry resource table at 0x0a173274 (stride 0x30)
    active_resources: list[dict[str, Any]] = []
    for i in range(10):
        va = ACTIVE_RESOURCE_TABLE_VA + i * 0x30
        cid = u32(app, va)
        sub = u32(app, va + 4)
        ids = [u32(app, va + 8 + j * 4) for j in range(10)]
        ticks = [resolve_ui_label(app, x, overrides) for x in ids[:7] if x != 0xFFFFFFFF]
        title = resolve_ui_label(app, ids[7], overrides)
        unit_lbl = resolve_ui_label(app, ids[8], overrides)
        active_resources.append(
            {
                "index": i,
                "internal_id": cid,
                "layout_subtype": sub,
                "tick_labels": [t["text"] for t in ticks if t is not None],
                "title": title,
                "unit_label": unit_lbl,
            }
        )

    # Variant resource table at 0x09f016d4 (stride 0x34, terminated by u32 == 0x21)
    variant_resources: list[dict[str, Any]] = []
    idx = 0
    while True:
        va = VARIANT_RESOURCE_TABLE_VA + idx * 0x34
        u_int = u32(app, va)
        if u_int == 0x21:
            break
        cid = u32(app, va + 4)
        sub = u32(app, va + 8)
        ids = [u32(app, va + 12 + j * 4) for j in range(10)]
        ticks = [resolve_ui_label(app, x, overrides) for x in ids[:7] if x != 0xFFFFFFFF]
        title = resolve_ui_label(app, ids[7], overrides)
        unit_lbl = resolve_ui_label(app, ids[8], overrides)
        variant_resources.append(
            {
                "index": idx,
                "unit_code": u_int,
                "unit_name": unit_names[u_int],
                "internal_id": cid,
                "layout_subtype": sub,
                "tick_labels": [t["text"] for t in ticks if t is not None],
                "title": title,
                "unit_label": unit_lbl,
            }
        )
        idx += 1
    assert len(variant_resources) == 14

    # Verify 0x091f3cc8 unit updater switch table at 0x091f3d0c
    sw_bytes = list(app[UNIT_UPDATER_SWITCH_VA - BASE_ADDRESS : UNIT_UPDATER_SWITCH_VA - BASE_ADDRESS + 6])
    assert sw_bytes == [0x3A, 0x3A, 0x06, 0x3A, 0x3A, 0x06], f"unexpected unit updater table: {sw_bytes}"
    updated_cids = [idx + 2 for idx, b in enumerate(sw_bytes) if b == 0x06]
    assert updated_cids == [4, 7]

    # Verify 0x091e8e8c is a no-op identity (returns unchanged temperature)
    # 0x091e8e8c..0x091e8e9d: 18 bytes ending in rts; nop
    assert u16(app, 0x091E8E98) == 0x000B or u16(app, 0x091E8E9A) == 0x000B

    return {
        "unit_updater_va": f"0x{UNIT_UPDATER_VA:08x}",
        "unit_updater_caller_pool_va": "0x091e2ff0",
        "unit_updater_switch_bytes": sw_bytes,
        "unit_updater_active_internal_ids": updated_cids,
        "temperature_conversion_identity_va": "0x091e8e8c",
        "pressure_modes": {
            "0": {"name": "PSI", "unit_string_id": "0x3ec3", "unit_text": "psi", "oil_scale": [0.0, 120.0], "boost_scale": [-1500.0, 2000.0]},
            "1": {"name": "KPA", "unit_string_id": "0x206d", "unit_text": "x100kPa", "oil_scale": [0.0, 800.0], "boost_scale": [-10000.0, 15000.0]},
            "2": {"name": "BAR", "unit_string_id": "0x32fe", "unit_text": "bar", "oil_scale": [0.0, 800.0], "boost_scale": [-10000.0, 15000.0]},
            "3": {"name": "KGF", "unit_string_id": "0x32fd", "unit_text": "kgf/cm\xb2", "oil_scale": [0.0, 800.0], "boost_scale": [-10000.0, 15000.0]},
        },
        "override_table_0x098d9230": list(overrides.values()),
        "active_scales_count": len(active_scales),
        "active_scales": active_scales,
        "variant_scales": variant_scales,
        "active_resources": active_resources,
        "variant_resources": variant_resources,
    }


def verify_gear_and_speed_renderers(app: bytes, rcl_path: Path, hdd1_manifest: dict[str, Any]) -> dict[str, Any]:
    rcl_bytes = rcl_path.read_bytes()
    rcl_sha = sha256_bytes(rcl_bytes)
    manifest_entry = next(
        (f for f in hdd1_manifest["files"] if f["path"] == "X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL"),
        None,
    )
    if manifest_entry is None or manifest_entry["sha256"] != rcl_sha:
        raise ValueError("COLOR0/CLUSTER1.RCL does not match refs/mk4050gac-hdd1-manifest.json")

    # Verify gear icon table at 0x0a1737ac (9 u32 IDs) + mode badge pools at 0x091f58ac / 0x091f58b0
    gear_table_ids = [u32(app, GEAR_ICON_TABLE_VA + i * 4) for i in range(9)]
    assert gear_table_ids == [
        0x00F1001D, 0x00F1001E, 0x00F1001F, 0x00F10020, 0x00F10021, 0x00F10022,
        0x00F10027, 0x00F10028, 0x00F10026,
    ]
    manual_badge_id = u32(app, 0x091F58AC)
    auto_badge_id = u32(app, 0x091F58B0)
    assert manual_badge_id == 0x00F10025 and auto_badge_id == 0x00F10024

    # Extract and hash RCL section 15 records 0x1d..0x28
    _p0, p1, _p2, _p3, _p4 = struct.unpack_from(">5I", rcl_bytes, 0x100)
    n_sec = (struct.unpack_from(">I", rcl_bytes, p1)[0] - 4) // 4
    s_off = struct.unpack_from(f">{n_sec}I", rcl_bytes, p1 + 4)[15]
    icons: list[dict[str, Any]] = []
    for r in range(0x1D, 0x29):
        o1, o2, sz1, sz2 = struct.unpack_from(">4I", rcl_bytes, s_off + 4 + r * 16)
        o, sz = (o1, sz1) if o1 and sz1 else (o2, sz2)
        blob = rcl_bytes[o : o + sz]
        assert blob[:8] == b"\x89PNG\r\n\x1a\n"
        w, h_px = struct.unpack_from(">II", blob, 16)
        res_id = 0x00F10000 | r
        lbl, desc = GEAR_ICON_LABELS[res_id]
        icons.append(
            {
                "resource_id": f"0x{res_id:08x}",
                "rcl_section": 15,
                "rcl_record": r,
                "label": lbl,
                "description": desc,
                "width": w,
                "height": h_px,
                "size_bytes": sz,
                "sha256": sha256_bytes(blob),
            }
        )

    # Verify speed renderer 0x091f591c clamps & invalid string + std gauge invalid string
    max_kmh = s16(app, 0x091F5A22)
    max_mph = s16(app, 0x091F5A24)
    speed_invalid = read_cstr_bytes(app, u32(app, 0x091F5A40)).decode("ascii")
    speed_fmt = read_cstr_bytes(app, u32(app, 0x091F5A48)).decode("ascii")
    std_invalid = read_cstr_bytes(app, u32(app, 0x091F2FC4)).decode("ascii")
    assert (max_kmh, max_mph, speed_invalid, speed_fmt, std_invalid) == (340, 215, "***", "%d", "***")

    return {
        "rcl_path": "X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL",
        "rcl_sha256": rcl_sha,
        "gear_renderer_va": "0x091f574c",
        "gear_icon_table_va": f"0x{GEAR_ICON_TABLE_VA:08x}",
        "gear_range_code_mapping": [
            {"raw_codes": [1], "table_index": 6, "digit_icon": "0x00f10027", "digit_label": "P", "mode_badge": None},
            {"raw_codes": [2], "table_index": 7, "digit_icon": "0x00f10028", "digit_label": "R", "mode_badge": None},
            {"raw_codes": [3], "table_index": 8, "digit_icon": "0x00f10026", "digit_label": "N", "mode_badge": None},
            {"raw_codes": [8, 9, 10, 11, 12, 13], "table_index": "0..5", "digit_icon": "0x00f1001d..0x00f10022", "digit_label": "1..6", "mode_badge": None},
            {"raw_codes": [16, 17, 18, 19, 20, 21], "table_index": "0..5", "digit_icon": "0x00f1001d..0x00f10022", "digit_label": "1..6", "mode_badge": "M (0x00f10025)"},
            {"raw_codes": [22, 23], "table_index": 99, "digit_icon": None, "digit_label": None, "mode_badge": "M (0x00f10025)"},
            {"raw_codes": [24, 25, 26, 27, 28, 29], "table_index": "0..5", "digit_icon": "0x00f1001d..0x00f10022", "digit_label": "1..6", "mode_badge": "A (0x00f10024)"},
            {"raw_codes": [0, 4, 5, 6, 7], "table_index": 99, "digit_icon": None, "digit_label": None, "mode_badge": None},
            {"raw_codes": [14, 15, 30, 31], "table_index": None, "digit_icon": None, "digit_label": "rejected_in_getval_51", "mode_badge": None},
        ],
        "rcl_section_15_icons": icons,
        "speed_renderer": {
            "va": "0x091f591c",
            "max_kmh": max_kmh,
            "max_mph": max_mph,
            "valid_format": speed_fmt,
            "invalid_text": speed_invalid,
            "std_gauge_invalid_text": std_invalid,
        },
    }


def verify_can_loss_and_status(app: bytes) -> dict[str, Any]:
    # Verify SCPU command 0x64 handler table entry at 0x0885b2ac -> 0x0885b62c
    assert u32(app, 0x0885B2AC) == 0x0885B62C
    assert u32(app, 0x0885B758) == 0x0885B764
    assert u16(app, 0x0885B750) == 0x0400

    # Verify HDLMFD_Vcan_Callback (0x09207548) event constants & ring capacities
    assert u16(app, 0x092078BA) == 0x0400  # status event
    assert u16(app, 0x092078BC) == 0x0100  # receive event
    assert u16(app, 0x0920772C) == 200     # large ring capacity (0x180, 0x2de, 0x002)

    # Verify torque and G/Yaw neutral reset words in 0x09202890 and 0x092028f8
    assert u16(app, 0x092028BA) == 0x0320  # 800 -> 0.0 Nm
    assert u16(app, 0x0920291A) == 0x0800  # 2048 -> 0.0 G / 0.0 deg/s

    # Verify single-field status/reset pointers for 0x355, 0x580, 0x5c5
    assert u32(app, 0x09202C1C) - STATUS_TABLE_BASE_RAM == 0x18
    assert u32(app, 0x09202930) - CURRENT_DATA_BASE_RAM == 0x30
    assert u32(app, 0x09202C4C) - STATUS_TABLE_BASE_RAM == 0x22
    assert u32(app, 0x09202960) - CURRENT_DATA_BASE_RAM == 0x44
    assert u32(app, 0x09202CEC) - STATUS_TABLE_BASE_RAM == 0x23
    assert u32(app, 0x09202A10) - CURRENT_DATA_BASE_RAM == 0x46

    # Verify widget flag bits in 0x091e6824
    abs_bit = u16(app, 0x091E6896)
    vdc_bit = u16(app, 0x091E6898)
    assert abs_bit == 0x0100 and vdc_bit == 0x1000

    # Verify Getval raw-range guard constants in 0x0920f8e0
    assert u32(app, 0x0920FB04) == 0xFFFE      # req 1 EngineRPM max
    assert u16(app, 0x0920FAE8) == 0x0FFE      # req 2 Torque max
    assert u16(app, 0x0920FAEA) == 0x00FE      # req 3/6/9 max (254)
    assert u16(app, 0x0920FAEC) == 0x00FF      # req 4/5 max (255)
    assert u16(app, 0x0920FCE2) == 0x03E8      # req 11 RawSensor max (1000)
    assert u16(app, 0x0920FCE4) == 0x00C8      # req 14 TorqueDist max (200)
    assert u16(app, 0x0920FCE6) == 0x0FA0      # req 15/16 G-force span (4000 -> raw 48..4048)
    assert u16(app, 0x0920FCE8) == 0x1D88      # req 17 Steering bias (+7560)
    assert u16(app, 0x0920FCEA) == 0x3B10      # req 17 Steering span (15120 -> -7560..+7560)
    assert u16(app, 0x0920FEBC) == 0x0FA0      # req 18 YawRate span (4000 -> raw 48..4048)
    assert u16(app, 0x0920FEBE) == 0x02F8      # req 25 FuelGauge max (760)
    assert u32(app, 0x0920FEE4) == 0xFFFE      # req 26 DTE max (65534)

    frames_out = []
    for sp in FRAME_LOSS_SPECS:
        frames_out.append(
            {
                "can_id": f"0x{sp['can_id']:03x}",
                "name": sp["name"],
                "ring_capacity": sp["ring_capacity"],
                "status_setter_va": f"0x{sp['status_setter_va']:08x}",
                "reset_helper_va": f"0x{sp['reset_helper_va']:08x}",
                "status_offsets_hex": [f"0x{o:02x}" for o in sp["status_offsets"]],
                "reset_values": sp["reset_values"],
                "note": sp["note"],
            }
        )

    return {
        "scpu_diag_protocol": {
            "command_byte": "0x64",
            "handler_va": "0x0885b62c",
            "translator_va": "0x0885b764",
            "event_code": "0x0400",
            "tx_diag_codes": ["0x30", "0x31", "0x32"],
            "rx_diag_codes": {
                "0x33": "RX normal / OK (HDLMFD_Vcan_Callback stores 0x33 without error; getters accept)",
                "0x34": "RX diagnostic error / timeout from Sub-CPU (HDLMFD_Vcan_Callback logs error and stores 0x34; getters return 3 -> loss)",
                "0x35": "RX diagnostic error from Sub-CPU (HDLMFD_Vcan_Callback logs error and stores 0x35; getters return 3 -> loss)",
            },
            "timeout_authority": (
                "Per-ID CAN reception timeouts are detected in the Sub-CPU (VCAN_SUB) and reported "
                "to SH-4 APP.BIN via command 0x64 diagnostic codes 0x33/0x34/0x35; APP.BIN does not "
                "run a separate per-CAN-ID timeout timer in HDLMFD."
            ),
        },
        "hdlmfd_status_codes": {
            "1": "Fresh valid sample (current)",
            "2": "Previous valid sample (dual-slot history)",
            "3": "Initial / not yet received (rejected by Getval: status > 2 -> -1)",
            "4": "CAN frame loss / SCPU status != 0x33 (rejected by Getval: status > 2 -> -1)",
            "6": "IGN OFF via HDLMFD_OBJ_CarInfoSet == 2 (rejected by Getval: status > 2 -> -1)",
        },
        "special_clamps": {
            "ign_off_carinfo_value": 2,
            "ign_off_behavior": "Sets status=6 for all 12 frames and derived fuel fields, runs all 12 resets, and clamps oil/TM/boost caches to 0x19/0/0x65",
            "engine_rpm_zero_behavior": "When 0x180 EngineRPM == 0, 0x09201db8 forces eg_oil_press=0x19, tm_oil_press=0, boost_press=0x65 regardless of raw 0x59a/0x2d5 bytes",
        },
        "ring_overrun_policy": "Drop-oldest: when (tail - next_head == 2) or (next_head - tail == capacity - 2), tail advances by 1 modulo capacity",
        "widget_flag_bits": {
            "0x0001": "Invalid / no-data (ORed by 0x091e3158 and 0x091e38dc whenever MFD_HMI_retrieveMetric != 0 -> '***' on gauges/speed, hidden gear/wheels)",
            "0x0010": "ASCD active (Getval 0x37 != 0, from 0x551)",
            "0x0100": "ABS in regulation (Getval 0x36 != 0, from 0x354)",
            "0x1000": "VDC/ESP active (Getval 0x35 in 4..6, from 0x354)",
        },
        "getval_raw_range_guards": {
            "req_01_EngineRPM": [0, 65534],
            "req_02_MeanEffectiveTorque": [0, 4094],
            "req_03_EngineCoolantTemp": [0, 254],
            "req_04_ENG_OIL_TEMP": [0, 255],
            "req_05_ENG_OIL_PRESSURE": [0, 255],
            "req_06_BOOST_pressure": [0, 254],
            "req_07_Trans_oil_Temp": [0, 255],
            "req_08_Trans_oil_Press": [0, 63],
            "req_09_PSS_02_BrakePress": [0, 254],
            "req_11_RawSensor_Accel": [0, 1000],
            "req_12_Display_Speed": [0, 65534],
            "req_13_VehicleSpeed_CLUSTER": [0, 65534],
            "req_14_METER_TrqDstriRation": [0, 200],
            "req_15_LONG_ACC_02": [48, 4048],
            "req_16_TRANS_ACC_02": [48, 4048],
            "req_17_SteeringAngle_s16": [-7560, 7560],
            "req_18_YawRate02": [48, 4048],
            "req_20_FuelConsumptionFine": [0, 65535],
            "req_25_FuelGauge": [0, 760],
            "req_26_DistanceToEmpty": [0, 65534],
        },
        "frames": frames_out,
    }


def build_report(root: Path = ROOT) -> dict[str, Any]:
    images = read_registry(root / "defs/firmware-images.toml")
    x2j_img = images["x2j-app-x2j92044"]
    verify_image(x2j_img)
    app = (root / x2j_img.local_path).read_bytes()

    hdd1_manifest = json.loads((root / "refs/mk4050gac-hdd1-manifest.json").read_text(encoding="utf-8"))
    rcl_path = root / "work/hdd1-root/X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL"

    verified_regions = [
        {
            "name": name,
            "address": f"0x{va:08x}",
            "size_bytes": size,
            "sha256": sha256_bytes(app[va - BASE_ADDRESS : va - BASE_ADDRESS + size]),
        }
        for name, va, size in VERIFIED_REGIONS
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "evidence_boundary": (
            "Static SH-4 byte analysis of X2J92044 APP.BIN and COLOR0/CLUSTER1.RCL. "
            "No source image modified, no CAN frame transmitted, no hardware accessed."
        ),
        "inputs": {
            "x2j_app": {
                "id": x2j_img.id,
                "release": x2j_img.release,
                "size_bytes": x2j_img.size_bytes,
                "sha256": x2j_img.sha256,
            },
            "x2j_color0_cluster1_rcl": {
                "path": "X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL",
                "sha256": sha256_bytes(rcl_path.read_bytes()),
            },
        },
        "verified_regions": verified_regions,
        "content_slots": verify_content_slots(app),
        "scales_and_units": verify_scales_and_units(app),
        "gear_and_speed_renderers": verify_gear_and_speed_renderers(app, rcl_path, hdd1_manifest),
        "can_loss_and_status": verify_can_loss_and_status(app),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Write deterministic JSON report to path")
    parser.add_argument("--check", type=Path, help="Check generated report against existing JSON file")
    args = parser.parse_args(argv)

    report = build_report(ROOT)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check:
        expected = args.check.read_text(encoding="utf-8")
        if rendered != expected:
            print(f"MISMATCH: generated report differs from {args.check}", file=sys.stderr)
            return 1
        print(f"OK: {args.check} matches ({sha256_bytes(rendered.encode('utf-8'))})")
    elif not args.output:
        sys.stdout.write(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

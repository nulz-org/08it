"""Gear/speed renderer and CAN loss/status contract verification."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

from tools._app_mfd_hmi_contracts.content_and_units import (
    read_cstr_bytes,
    s16,
    sha256_bytes,
    u16,
    u32,
)
from tools._app_mfd_hmi_contracts.specs import (
    CURRENT_DATA_BASE_RAM,
    FRAME_LOSS_SPECS,
    GEAR_ICON_LABELS,
    GEAR_ICON_TABLE_VA,
    STATUS_TABLE_BASE_RAM,
)

if TYPE_CHECKING:
    from pathlib import Path


def verify_gear_and_speed_renderers(
    app: bytes, rcl_path: Path, hdd1_manifest: dict[str, Any]
) -> dict[str, Any]:
    rcl_bytes = rcl_path.read_bytes()
    rcl_sha = sha256_bytes(rcl_bytes)
    manifest_entry = next(
        (
            f
            for f in hdd1_manifest["files"]
            if f["path"] == "X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL"
        ),
        None,
    )
    if manifest_entry is None or manifest_entry["sha256"] != rcl_sha:
        raise ValueError(
            "COLOR0/CLUSTER1.RCL does not match refs/mk4050gac-hdd1-manifest.json"
        )

    gear_table_ids = [u32(app, GEAR_ICON_TABLE_VA + i * 4) for i in range(9)]
    assert gear_table_ids == [
        0x00F1001D,
        0x00F1001E,
        0x00F1001F,
        0x00F10020,
        0x00F10021,
        0x00F10022,
        0x00F10027,
        0x00F10028,
        0x00F10026,
    ]
    manual_badge_id = u32(app, 0x091F58AC)
    auto_badge_id = u32(app, 0x091F58B0)
    assert manual_badge_id == 0x00F10025
    assert auto_badge_id == 0x00F10024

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

    max_kmh = s16(app, 0x091F5A22)
    max_mph = s16(app, 0x091F5A24)
    speed_invalid = read_cstr_bytes(app, u32(app, 0x091F5A40)).decode("ascii")
    speed_fmt = read_cstr_bytes(app, u32(app, 0x091F5A48)).decode("ascii")
    std_invalid = read_cstr_bytes(app, u32(app, 0x091F2FC4)).decode("ascii")
    assert (max_kmh, max_mph, speed_invalid, speed_fmt, std_invalid) == (
        340,
        215,
        "***",
        "%d",
        "***",
    )

    return {
        "rcl_path": "X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL",
        "rcl_sha256": rcl_sha,
        "gear_renderer_va": "0x091f574c",
        "gear_icon_table_va": f"0x{GEAR_ICON_TABLE_VA:08x}",
        "gear_range_code_mapping": [
            {
                "raw_codes": [1],
                "table_index": 6,
                "digit_icon": "0x00f10027",
                "digit_label": "P",
                "mode_badge": None,
            },
            {
                "raw_codes": [2],
                "table_index": 7,
                "digit_icon": "0x00f10028",
                "digit_label": "R",
                "mode_badge": None,
            },
            {
                "raw_codes": [3],
                "table_index": 8,
                "digit_icon": "0x00f10026",
                "digit_label": "N",
                "mode_badge": None,
            },
            {
                "raw_codes": [8, 9, 10, 11, 12, 13],
                "table_index": "0..5",
                "digit_icon": "0x00f1001d..0x00f10022",
                "digit_label": "1..6",
                "mode_badge": None,
            },
            {
                "raw_codes": [16, 17, 18, 19, 20, 21],
                "table_index": "0..5",
                "digit_icon": "0x00f1001d..0x00f10022",
                "digit_label": "1..6",
                "mode_badge": "M (0x00f10025)",
            },
            {
                "raw_codes": [22, 23],
                "table_index": 99,
                "digit_icon": None,
                "digit_label": None,
                "mode_badge": "M (0x00f10025)",
            },
            {
                "raw_codes": [24, 25, 26, 27, 28, 29],
                "table_index": "0..5",
                "digit_icon": "0x00f1001d..0x00f10022",
                "digit_label": "1..6",
                "mode_badge": "A (0x00f10024)",
            },
            {
                "raw_codes": [0, 4, 5, 6, 7],
                "table_index": 99,
                "digit_icon": None,
                "digit_label": None,
                "mode_badge": None,
            },
            {
                "raw_codes": [14, 15, 30, 31],
                "table_index": None,
                "digit_icon": None,
                "digit_label": "rejected_in_getval_51",
                "mode_badge": None,
            },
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
    assert u32(app, 0x0885B2AC) == 0x0885B62C
    assert u32(app, 0x0885B758) == 0x0885B764
    assert u16(app, 0x0885B750) == 0x0400

    assert u16(app, 0x092078BA) == 0x0400
    assert u16(app, 0x092078BC) == 0x0100
    assert u16(app, 0x0920772C) == 200

    assert u16(app, 0x092028BA) == 0x0320
    assert u16(app, 0x0920291A) == 0x0800

    assert u32(app, 0x09202C1C) - STATUS_TABLE_BASE_RAM == 0x18
    assert u32(app, 0x09202930) - CURRENT_DATA_BASE_RAM == 0x30
    assert u32(app, 0x09202C4C) - STATUS_TABLE_BASE_RAM == 0x22
    assert u32(app, 0x09202960) - CURRENT_DATA_BASE_RAM == 0x44
    assert u32(app, 0x09202CEC) - STATUS_TABLE_BASE_RAM == 0x23
    assert u32(app, 0x09202A10) - CURRENT_DATA_BASE_RAM == 0x46

    abs_bit = u16(app, 0x091E6896)
    vdc_bit = u16(app, 0x091E6898)
    assert abs_bit == 0x0100
    assert vdc_bit == 0x1000

    assert u32(app, 0x0920FB04) == 0xFFFE
    assert u16(app, 0x0920FAE8) == 0x0FFE
    assert u16(app, 0x0920FAEA) == 0x00FE
    assert u16(app, 0x0920FAEC) == 0x00FF
    assert u16(app, 0x0920FCE2) == 0x03E8
    assert u16(app, 0x0920FCE4) == 0x00C8
    assert u16(app, 0x0920FCE6) == 0x0FA0
    assert u16(app, 0x0920FCE8) == 0x1D88
    assert u16(app, 0x0920FCEA) == 0x3B10
    assert u16(app, 0x0920FEBC) == 0x0FA0
    assert u16(app, 0x0920FEBE) == 0x02F8
    assert u32(app, 0x0920FEE4) == 0xFFFE

    frames_out = [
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
        for sp in FRAME_LOSS_SPECS
    ]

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

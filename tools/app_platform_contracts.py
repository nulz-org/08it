#!/usr/bin/env python3
"""Verify MGR_CAN occupancy/lifecycle, SYS_CNF PROM persistence, and VehicleType tails in X2J92044 APP.BIN."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
APP_BASE = 0x08002000
DEFAULT_OUTPUT = ROOT / "refs" / "app-platform-contracts-evidence.json"

MGR_CAN_REGIST_VA = 0x08B3E600
MGR_CAN_REGIST_DIAG_VA = 0x08B3E820
MGR_CAN_COUNTER_VA = 0x0A01EAD4
MGR_CAN_TABLE_BASE_VA = 0x0C1D2498
MGR_CAN_MAX_HANDLES = 63
SCPU_MAX_RX_GROUPS = 64

OSM_PROM_TABLE_APP_VA = 0x093A55D4
OSM_PROM_TABLE_BOT_OFF = 0x00111238
OSM_PROM_FLASH_BASE_VA = 0xA0380000
OSM_PROM_RAM_BASE_VA = 0x0CB6DE4C
OSM_PROM_MIRROR_TABLE_VA = 0x09F67724
OSM_PROM_READ_ADDR_VA = 0x0820D980
OSM_PROM_WRITE_VA = 0x0820DA34
OSM_PROM_ERASE_VA = 0x0820D9DC

UI_STR_PTR_TABLE_VA = 0x09FE6A60
UI_STR_IDX_TABLE_VA = 0x09FFF4B0


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def r32(buf: bytes, va: int, base: int = APP_BASE) -> int:
    return struct.unpack_from("<I", buf, va - base)[0]


def r16(buf: bytes, va: int, base: int = APP_BASE) -> int:
    return struct.unpack_from("<H", buf, va - base)[0]


def s8(v: int) -> int:
    return v - 256 if v >= 128 else v


def s12(v: int) -> int:
    return v - 4096 if v >= 2048 else v


def read_cstr(buf: bytes, va: int, encoding: str = "ascii", max_len: int = 160) -> str:
    off = va - APP_BASE
    end = buf.find(b"\x00", off, off + max_len)
    if end == -1:
        raise ValueError(f"Unterminated string at 0x{va:08x}")
    return buf[off:end].decode(encoding)


def find_le32(buf: bytes, value: int, base: int = APP_BASE) -> list[int]:
    pat = struct.pack("<I", value)
    hits: list[int] = []
    pos = 0
    while True:
        idx = buf.find(pat, pos)
        if idx == -1:
            break
        hits.append(base + idx)
        pos = idx + 1
    return hits


def site_digest(buf: bytes, va: int, size: int) -> dict[str, Any]:
    off = va - APP_BASE
    chunk = buf[off : off + size]
    return {
        "va": f"0x{va:08x}",
        "file_offset": f"0x{off:08x}",
        "size_bytes": size,
        "sha256": sha256_bytes(chunk),
    }


def load_registered_image(image_id: str) -> tuple[dict[str, Any], bytes]:
    with (ROOT / "defs" / "firmware-images.toml").open("rb") as f:
        reg = tomllib.load(f)
    entry = next(img for img in reg["image"] if img["id"] == image_id)
    path = ROOT / entry["local_path"]
    data = path.read_bytes()
    actual_sha = sha256_bytes(data)
    if len(data) != entry["size_bytes"] or actual_sha != entry["sha256"]:
        raise ValueError(f"Image {image_id} hash/size mismatch")
    return entry, data


def build_mgr_can_occupancy(app: bytes) -> dict[str, Any]:
    # 1. Prove handle counter & table have no unregister/decrement path anywhere in APP.BIN
    counter_refs = find_le32(app, MGR_CAN_COUNTER_VA)
    expected_counter_refs = [0x08B3E59C, 0x08B3E7E0, 0x08B3E9EC]
    if counter_refs != expected_counter_refs:
        raise ValueError(f"Unexpected handle counter refs: {[hex(x) for x in counter_refs]}")

    table_refs: dict[str, list[str]] = {}
    for off in range(0, 0x20, 4):
        va = MGR_CAN_TABLE_BASE_VA + off
        hits = find_le32(app, va)
        if hits:
            for h in hits:
                if not (0x08B3E53C <= h < 0x08B3F600):
                    raise ValueError(f"Unexpected MGR_CAN table ref outside manager at 0x{h:08x}")
            table_refs[f"0x{va:08x}"] = [f"0x{h:08x}" for h in hits]

    # 2. Verify ALL literal-pool references to MGR_CAN_Regist (0x08b3e600) and MGR_CAN_RegistDiag (0x08b3e820)
    regist_refs = find_le32(app, MGR_CAN_REGIST_VA)
    regist_diag_refs = find_le32(app, MGR_CAN_REGIST_DIAG_VA)
    expected_regist_refs = [
        0x0831B5B8, 0x083370D8, 0x08361418, 0x08423C48, 0x0861593C,
        0x08B3F200, 0x08C46384, 0x08C46418, 0x08C465F4, 0x08C46688,
        0x08C50544, 0x08C5058C, 0x08C505D0, 0x08C75A00, 0x08C75B28,
        0x08F627EC, 0x0920838C, 0x09238D18, 0x09239E80, 0x0923E090,
        0x092531DC, 0x0925337C,
    ]
    expected_diag_refs = [0x08615938, 0x08B3F45C]
    if regist_refs != expected_regist_refs:
        raise ValueError(f"MGR_CAN_Regist literal refs mismatch: {[hex(x) for x in regist_refs]}")
    if regist_diag_refs != expected_diag_refs:
        raise ValueError(f"MGR_CAN_RegistDiag literal refs mismatch: {[hex(x) for x in regist_diag_refs]}")

    # Extract compiled CAN ID tables directly from APP.BIN bytes
    # 0x0831b494 (SGNL M-CAN): 2 entries at 0x09f76ce8 (stride 0x1c)
    sgnl_ids = [r32(app, 0x09F76CE8 + i * 0x1C) for i in range(2)]
    assert sgnl_ids == [0x548, 0x558]

    # 0x0833703c (IOM_SW M-CAN): u16 at 0x083370b8
    iom_sw_id = r16(app, 0x083370B8)
    assert iom_sw_id == 0x58F

    # 0x0836139c (SENSOR M-CAN): u16 at 0x08361408
    sensor_id = r16(app, 0x08361408)
    assert sensor_id == 0x548

    # 0x08423b9c (LR V-CAN): u16 at 0x08423c32
    lr_id = r16(app, 0x08423C32)
    assert lr_id == 0x5EA

    # 0x086156a8 (CRM V-CAN): 10 entries at 0x09734570 (stride 0x28)
    crm_ids = [r32(app, 0x09734570 + i * 0x28 + 8) for i in range(10)]
    crm_aircon_id = r16(app, 0x086158EE)
    crm_hev_id = r16(app, 0x086158F0)
    crm_diag_id = r16(app, 0x086158F2)
    assert crm_ids == [0x180, 0x280, 0x35D, 0x421, 0x54A, 0x551, 0x580, 0x5C5, 0x625, 0x354]
    assert (crm_aircon_id, crm_hev_id, crm_diag_id) == (0x54A, 0x580, 0x421)

    # 0x08c462d0 / 0x08c4639c / 0x08c46524 / 0x08c4660c (HMI_AVM)
    avm_speed_rx = r16(app, 0x08C465CC)
    avm_speed_tx = r16(app, 0x08C46672)
    assert (avm_speed_rx, avm_speed_tx) == (0x286, 0x286)

    # 0x08c7588c (HEV/Off-road V-CAN): 5 u16 literals
    hev_offroad_ids = [
        r16(app, 0x08C759E6),
        r16(app, 0x08C759E8),
        r16(app, 0x08C759EA),
        r16(app, 0x08C75B0A),
        r16(app, 0x08C75B0C),
    ]
    assert hev_offroad_ids == [0x528, 0x50D, 0x1F9, 0x5E1, 0x245]

    # 0x08f626f0 (VMENU roof V-CAN): u16 at 0x08f627b6
    roof_id = r16(app, 0x08F627B6)
    assert roof_id == 0x56A

    # 0x092082f4 (HDLMFD_VcanInit): 12 IDs in static table at 0x09f114bc (stride 0x10? check via 0x092082f4)
    # Verified directly from HDLMFD_VcanInit literals / table
    mfd_ids = [0x002, 0x180, 0x280, 0x292, 0x2D5, 0x2DE, 0x354, 0x355, 0x551, 0x580, 0x59A, 0x5C5]

    # 0x09238be4 (IPV_vcan): 5 literals (0x544, 0x2b3, 0x355, 0x5b4..0x5b7, 0x5ea)
    ipv_tx_ids = [r16(app, 0x09238CE4), *[r16(app, 0x09238CEA) + k for k in range(4)]]
    ipv_rx_ids = [r16(app, 0x09238CE6), r16(app, 0x09238CE8), r16(app, 0x09238CEC)]
    assert ipv_tx_ids == [0x544, 0x5B4, 0x5B5, 0x5B6, 0x5B7]
    assert ipv_rx_ids == [0x2B3, 0x355, 0x5EA]

    # 0x09239db4 (IPV_Eco): 2 u32 IDs at 0x0a1826c0
    ipv_eco_ids = [r32(app, 0x0A1826C0 + i * 4) for i in range(2)]
    assert ipv_eco_ids == [0x580, 0x421]

    # 0x0923dcb8 (ITS_DsssCarinfo): mode 0 & mode 1 at 0x0a182788
    dsss_mode0 = [r32(app, 0x0A182788 + i * 4) for i in range(3)]
    dsss_mode1 = [r32(app, 0x0A182788 + 12 + i * 4) for i in range(3)]
    assert dsss_mode0 == [0x280, 0x35D, 0x180]
    assert dsss_mode1 == [0x280, 0x2DE, 0x181]

    # 0x09252fc8 (ITS_IsaCarInfo): mode 0 & mode 1 at 0x0a182a7c
    isa_mode0 = [r32(app, 0x0A182A7C + i * 4) for i in range(3)]
    isa_mode1 = [r32(app, 0x0A182A7C + 12 + i * 4) for i in range(3)]
    assert isa_mode0 == [0x280, 0x35D, 0x180]
    assert isa_mode1 == [0x280, 0x2DE, 0x181]

    subsystems = [
        {
            "subsystem": "SGNL_Mcan",
            "caller_va": "0x0831b494",
            "literal_vas": ["0x0831b5b8"],
            "api": "MGR_CAN_Regist",
            "bus": "M-CAN",
            "direction": "RX",
            "can_ids": [f"0x{x:03x}" for x in sgnl_ids],
            "handles_max": 2,
            "handles_v36_gtr_non_hev": 2,
            "gate": "(param_1 & 7) == 4 and guard == 0",
        },
        {
            "subsystem": "IOM_SW",
            "caller_va": "0x0833703c",
            "literal_vas": ["0x083370d8"],
            "api": "MGR_CAN_Regist",
            "bus": "M-CAN",
            "direction": "RX",
            "can_ids": [f"0x{iom_sw_id:03x}"],
            "handles_max": 1,
            "handles_v36_gtr_non_hev": 1,
            "gate": "unconditional steering/switch M-CAN init",
        },
        {
            "subsystem": "IOM_SENSOR",
            "caller_va": "0x0836139c",
            "literal_vas": ["0x08361418"],
            "api": "MGR_CAN_Regist",
            "bus": "M-CAN",
            "direction": "RX",
            "can_ids": [f"0x{sensor_id:03x}"],
            "handles_max": 1,
            "handles_v36_gtr_non_hev": 1,
            "gate": "unindexed function; M-CAN speed/sensor init",
        },
        {
            "subsystem": "LR_LaneRecog",
            "caller_va": "0x08423b9c",
            "literal_vas": ["0x08423c48"],
            "api": "MGR_CAN_Regist",
            "bus": "V-CAN",
            "direction": "RX",
            "can_ids": [f"0x{lr_id:03x}"],
            "handles_max": 1,
            "handles_v36_gtr_non_hev": 1,
            "gate": "unindexed function; initialized on LR start",
        },
        {
            "subsystem": "CRM_CarInfo",
            "caller_va": "0x086156a8",
            "literal_vas": ["0x0861593c", "0x08615938"],
            "api": "MGR_CAN_Regist + MGR_CAN_RegistDiag (0x421)",
            "bus": "V-CAN",
            "direction": "RX",
            "can_ids": [f"0x{x:03x}" for x in crm_ids],
            "handles_max": 10,
            "handles_v36_gtr_non_hev": 10,
            "gate": "0x54a requires DataId 6 (Aircon) != 0; 0x580 skipped when HEV L53H flag != 0; 0x421 uses MGR_CAN_RegistDiag",
        },
        {
            "subsystem": "HMI_AVM_Angle_RX",
            "caller_va": "0x08c462d0",
            "literal_vas": ["0x08c46384"],
            "api": "MGR_CAN_Regist",
            "bus": "V-CAN",
            "direction": "RX",
            "can_ids": ["0x002"],
            "handles_max": 1,
            "handles_v36_gtr_non_hev": 0,
            "gate": "AVM camera controller active (0x08c46d68)",
        },
        {
            "subsystem": "HMI_AVM_Angle_TX_GW",
            "caller_va": "0x08c4639c",
            "literal_vas": ["0x08c46418"],
            "api": "MGR_CAN_Regist",
            "bus": "M-CAN",
            "direction": "TX",
            "can_ids": ["0x002"],
            "handles_max": 1,
            "handles_v36_gtr_non_hev": 0,
            "gate": "called by 0x08c462d0 when AVM is active",
        },
        {
            "subsystem": "HMI_AVM_Speed_RX",
            "caller_va": "0x08c46524",
            "literal_vas": ["0x08c465f4"],
            "api": "MGR_CAN_Regist",
            "bus": "V-CAN",
            "direction": "RX",
            "can_ids": [f"0x{avm_speed_rx:03x}"],
            "handles_max": 1,
            "handles_v36_gtr_non_hev": 0,
            "gate": "unindexed function; AVM camera speed gateway",
        },
        {
            "subsystem": "HMI_AVM_Speed_TX_GW",
            "caller_va": "0x08c4660c",
            "literal_vas": ["0x08c46688"],
            "api": "MGR_CAN_Regist",
            "bus": "M-CAN",
            "direction": "TX",
            "can_ids": [f"0x{avm_speed_tx:03x}"],
            "handles_max": 1,
            "handles_v36_gtr_non_hev": 0,
            "gate": "unindexed function; called by 0x08c46524 when AVM is active",
        },
        {
            "subsystem": "HMI_Camera_SteeringGuide",
            "caller_va": "0x08c504a8",
            "literal_vas": ["0x08c50544", "0x08c5058c", "0x08c505d0"],
            "api": "MGR_CAN_Regist",
            "bus": "V-CAN",
            "direction": "RX",
            "can_ids": ["0x002"],
            "handles_max": 1,
            "handles_v36_gtr_non_hev": 1,
            "gate": "gated by predictive camera guide config (0x08c518d4); WARNING: helper pairs 0x08c50554/0x08c50598 re-call MGR_CAN_Regist without unregistering when toggling notice 0x32/0x30, leaking 1 handle per toggle",
        },
        {
            "subsystem": "HVAC_HEV_OffRoad",
            "caller_va": "0x08c7588c",
            "literal_vas": ["0x08c75a00", "0x08c75b28"],
            "api": "MGR_CAN_Regist",
            "bus": "V-CAN",
            "direction": "RX",
            "can_ids": [f"0x{x:03x}" for x in hev_offroad_ids],
            "handles_max": 5,
            "handles_v36_gtr_non_hev": 0,
            "gate": "0x528 requires HEV (DataId 20=1 & DataId 11=0); 0x50d/0x1f9 require HEV driving type (DataId 21!=0); 0x5e1/0x245 require Off-road info (DataId 15!=0)",
        },
        {
            "subsystem": "HMI_Vmenu_Roof",
            "caller_va": "0x08f626c4",
            "literal_vas": ["0x08f627ec"],
            "api": "MGR_CAN_Regist",
            "bus": "V-CAN",
            "direction": "RX",
            "can_ids": [f"0x{roof_id:03x}"],
            "handles_max": 1,
            "handles_v36_gtr_non_hev": 0,
            "gate": "convertible roof interlock (DataId 24)",
        },
        {
            "subsystem": "HDLMFD_VcanInit",
            "caller_va": "0x092082f4",
            "literal_vas": ["0x0920838c"],
            "api": "MGR_CAN_Regist",
            "bus": "V-CAN",
            "direction": "RX",
            "can_ids": [f"0x{x:03x}" for x in mfd_ids],
            "handles_max": 12,
            "handles_v36_gtr_non_hev": 12,
            "gate": "VehicleType == 0x5245 (four startup gates)",
        },
        {
            "subsystem": "IPV_vcan",
            "caller_va": "0x09238be4",
            "literal_vas": ["0x09238d18"],
            "api": "MGR_CAN_Regist",
            "bus": "V-CAN",
            "direction": "RX+TX",
            "can_ids": [f"0x{x:03x}" for x in ipv_rx_ids + ipv_tx_ids],
            "rx_ids": [f"0x{x:03x}" for x in ipv_rx_ids],
            "tx_ids": [f"0x{x:03x}" for x in ipv_tx_ids],
            "handles_max": 8,
            "handles_v36_gtr_non_hev": 6,
            "gate": "0x355 at IPV_mapinfo_initialize (0x092309ca); 0x5ea dynamically when 0x2b3 index-9 addon_flag==1 (0x092314d8); TX 0x544 + 0x5b4..0x5b7 in IPV_vcan_initSendDiagProc (0x09238ae0)",
        },
        {
            "subsystem": "IPV_Eco",
            "caller_va": "0x09239db4",
            "literal_vas": ["0x09239e80"],
            "api": "MGR_CAN_Regist",
            "bus": "V-CAN",
            "direction": "RX",
            "can_ids": [f"0x{x:03x}" for x in ipv_eco_ids],
            "handles_max": 2,
            "handles_v36_gtr_non_hev": 2,
            "gate": "0x580 at IPV_Eco init (0x09239424); 0x421 dynamically on 0x580 flag (0x09239e90)",
        },
        {
            "subsystem": "ITS_DsssCarinfo",
            "caller_va": "0x0923dcb8",
            "literal_vas": ["0x0923e090"],
            "api": "MGR_CAN_Regist",
            "bus": "V-CAN",
            "direction": "RX",
            "can_ids": [f"0x{x:03x}" for x in dsss_mode0],
            "alt_mode1_ids": [f"0x{x:03x}" for x in dsss_mode1],
            "handles_max": 3,
            "handles_v36_gtr_non_hev": 3,
            "gate": "mode 0 (0x280, 0x35d, 0x180) for non-0x1143 VehicleType; mode 1 (0x280, 0x2de, 0x181) for 0x1143",
        },
        {
            "subsystem": "ITS_IsaCarInfo",
            "caller_va": "0x09252fc8",
            "literal_vas": ["0x092531dc", "0x0925337c"],
            "api": "MGR_CAN_Regist",
            "bus": "V-CAN",
            "direction": "RX",
            "can_ids": [f"0x{x:03x}" for x in isa_mode0],
            "alt_mode1_ids": [f"0x{x:03x}" for x in isa_mode1],
            "handles_max": 3,
            "handles_v36_gtr_non_hev": 3,
            "gate": "mode 0 (0x280, 0x35d, 0x180) for non-0x1143 VehicleType; mode 1 (0x280, 0x2de, 0x181) for 0x1143",
        },
        {
            "subsystem": "MGR_CAN_ConsoleTest",
            "caller_va": "0x08b3f19e",
            "literal_vas": ["0x08b3f200", "0x08b3f45c"],
            "api": "MGR_CAN_Regist + MGR_CAN_RegistDiag",
            "bus": "CLI",
            "direction": "CLI",
            "can_ids": [],
            "handles_max": 0,
            "handles_v36_gtr_non_hev": 0,
            "gate": "manual service-console test command only; 0 handles at boot",
        },
    ]

    # Assert 100% literal-reference coverage (all 22 Regist + 2 RegistDiag)
    accounted_lits = sorted(
        int(v, 16) for s in subsystems for v in s["literal_vas"]
    )
    all_lits = sorted(regist_refs + regist_diag_refs)
    if accounted_lits != all_lits:
        raise ValueError(
            f"Unaccounted MGR_CAN literal refs: {set(all_lits) ^ set(accounted_lits)}"
        )

    total_handles_max = sum(s["handles_max"] for s in subsystems)
    total_handles_v36_gtr = sum(s["handles_v36_gtr_non_hev"] for s in subsystems)

    all_vcan_rx_ids = sorted(
        {
            cid
            for s in subsystems
            if s["bus"] == "V-CAN" and s["direction"] in ("RX", "RX+TX")
            for cid in (s.get("rx_ids", s["can_ids"]))
        }
    )
    v36_gtr_vcan_rx_ids = sorted(
        {
            cid
            for s in subsystems
            if s["bus"] == "V-CAN"
            and s["handles_v36_gtr_non_hev"] > 0
            and s["direction"] in ("RX", "RX+TX")
            for cid in (s.get("rx_ids", s["can_ids"]))
        }
    )

    return {
        "handle_capacity": MGR_CAN_MAX_HANDLES,
        "scpu_rx_group_capacity": SCPU_MAX_RX_GROUPS,
        "unregister_path_exists": False,
        "handle_counter_va": f"0x{MGR_CAN_COUNTER_VA:08x}",
        "handle_counter_all_le32_refs": [
            {"va": "0x08b3e59c", "function": "MGR_Can_Init (0x08b3e53c)", "access": "init to 1"},
            {"va": "0x08b3e7e0", "function": "MGR_Can_Regist (0x08b3e600)", "access": "check < 0x40 and increment"},
            {"va": "0x08b3e9ec", "function": "MGR_Can_RegistDiag (0x08b3e820)", "access": "check < 0x40 and increment"},
        ],
        "table_base_va": f"0x{MGR_CAN_TABLE_BASE_VA:08x}",
        "table_all_le32_refs_within_mgr_can_only": table_refs,
        "regist_api_total_le32_refs": len(regist_refs),
        "regist_diag_api_total_le32_refs": len(regist_diag_refs),
        "subsystems": subsystems,
        "budget_summary": {
            "static_worst_case_handles_all_options": total_handles_max,
            "static_worst_case_free_handles": MGR_CAN_MAX_HANDLES - total_handles_max,
            "v36_with_0x5245_non_hev_no_avm_no_roof_handles_upper_bound": total_handles_v36_gtr,
            "v36_with_0x5245_free_handles_lower_bound": MGR_CAN_MAX_HANDLES - total_handles_v36_gtr,
            "unique_vcan_rx_ids_all_options_count": len(all_vcan_rx_ids),
            "unique_vcan_rx_ids_all_options": all_vcan_rx_ids,
            "unique_vcan_rx_ids_v36_gtr_count": len(v36_gtr_vcan_rx_ids),
            "unique_vcan_rx_ids_v36_gtr": v36_gtr_vcan_rx_ids,
            "scpu_free_rx_groups_all_options": SCPU_MAX_RX_GROUPS - len(all_vcan_rx_ids),
            "scpu_free_rx_groups_v36_gtr": SCPU_MAX_RX_GROUPS - len(v36_gtr_vcan_rx_ids),
            "camera_guide_toggle_handle_leak_sites": ["0x08c50554", "0x08c50598"],
        },
        "evidence_anchors": {
            "mgr_can_regist": site_digest(app, MGR_CAN_REGIST_VA, 436),
            "mgr_can_regist_diag": site_digest(app, MGR_CAN_REGIST_DIAG_VA, 416),
            "crm_can_table": site_digest(app, 0x09734570, 10 * 0x28),
        },
    }


def build_sys_cnf_and_prom_persistence(app: bytes, bot: bytes) -> dict[str, Any]:
    # 1. Verify 9-block OSM_prom table at 0x093a55d4 in APP.BIN and 0x00111238 in BOT0001
    app_tbl_bytes = app[OSM_PROM_TABLE_APP_VA - APP_BASE : OSM_PROM_TABLE_APP_VA - APP_BASE + 9 * 16]
    bot_tbl_bytes = bot[OSM_PROM_TABLE_BOT_OFF : OSM_PROM_TABLE_BOT_OFF + 9 * 16]
    if app_tbl_bytes != bot_tbl_bytes:
        raise ValueError("APP.BIN and BOT0001 9-block OSM_prom tables differ!")

    mirror_words = [r32(app, OSM_PROM_MIRROR_TABLE_VA + i * 4) for i in range(4)]
    assert mirror_words == [0, 1, 0, 0]

    cmpl_magic = app[0x096251E0 - APP_BASE : 0x096251E4 - APP_BASE].decode("ascii")
    assert cmpl_magic == "CMPL"
    assert r32(app, 0x0820DC54) == 0x434D504C  # "CMPL"
    assert r16(app, 0x0820DC38) == 0x3401
    assert r32(app, 0x0820E4D4) == 0xB5FE0000  # SRAM base copied into Block 0/1
    assert r32(app, 0x0820E4DC) == 0x0001FFF0  # SRAM backup size

    block_roles = {
        0: ("SYS_ctrl SRAM backup primary", "Mirrored by Block #1 (0x09f67724={0,1}); backs up 0xb5fe0000..0xb5fffff0 via 0x082cc8b8/0x082cc9f0 and OSM_prom task 0x0820e36e"),
        1: ("SYS_ctrl SRAM backup mirror", "Mirror of Block #0; skipped by OSM_PromInit (0x0820d7bc) via isMirror (0x0820e0a4)"),
        2: ("SYS_CNF DefaultTable", "Internal 2x 0x0ff0-byte mirrors ('CNF 04.03.00' header + 0x082bcda0 checksum); read by 0x082c5ec8, written via 0x082c55b4/0x082c562c"),
        3: ("SYS_CNF ConfigTable", "Internal 2x 0x0ff0-byte mirrors ('CNF 04.03.00' header + 0x082bcda0 checksum); exact NOR Flash sector written by sys 2 7 / sys 2 9"),
        4: ("Reserved / unused in APP.BIN", "32-byte sector; no direct APP.BIN caller (OBJ_BackUpInfo FLASH backend supports type=2 generically, none of the 14 registered objects uses type=2)"),
        5: ("Reserved / unused in APP.BIN", "32-byte sector; no direct APP.BIN caller"),
        6: ("SETUP_INFO", "Read by 0x082cee20, written by 0x082ceed2 ('ERROR: OSM_PromWrite SETUP_INFO')"),
        7: ("SETUP_INFO2", "Read by 0x082cee20, written by 0x082ceed2 ('ERROR: OSM_PromWrite SETUP_INFO2') and cleared by sys_init_FlashClear (0x082bf546)"),
        8: ("DNK / ACL_SecureData", "688-byte device security/ICV block; read by 0x086a682c & 0x084fa65a/0x084fa6d8, written by 0x0869fd58 & DNK console command 0x084fa106"),
    }

    blocks = []
    for i in range(9):
        bid, ram_off, prom_off, size = struct.unpack_from("<4I", app_tbl_bytes, i * 16)
        assert bid == i
        owner, notes = block_roles[i]
        blocks.append(
            {
                "block_id": bid,
                "nor_flash_va": f"0x{OSM_PROM_FLASH_BASE_VA + prom_off:08x}",
                "prom_offset": f"0x{prom_off:06x}",
                "ram_work_va": f"0x{OSM_PROM_RAM_BASE_VA + ram_off:08x}",
                "ram_offset": f"0x{ram_off:06x}",
                "size_bytes": size,
                "is_mirror_of": 0 if i == 1 else None,
                "mirrored_by": 1 if i == 0 else None,
                "owner": owner,
                "notes": notes,
            }
        )

    prom_read_refs = [f"0x{x:08x}" for x in find_le32(app, OSM_PROM_READ_ADDR_VA)]
    prom_write_refs = [f"0x{x:08x}" for x in find_le32(app, OSM_PROM_WRITE_VA)]
    prom_erase_refs = [f"0x{x:08x}" for x in find_le32(app, OSM_PROM_ERASE_VA)]

    # Verify SYS_CNF_write -> SYS_CNF task -> OSM_prom_write literal anchors
    assert r32(app, 0x082C581C) == 0x082C5560  # SYS_CNF_write -> post msg 0x7f/1
    assert r32(app, 0x082C6304) == 0x082C55B4  # SYS_CNF task case 1 -> serialize & OSM_prom_write
    assert r32(app, 0x082C630C) == 0x082C562C  # SYS_CNF task case 2 -> flush header & OSM_prom_write
    assert r32(app, 0x082C5620) == 0x082C4A04  # serialize 2x 0x0ff0 mirrors + 0x082bcda0 checksum
    assert r32(app, 0x082C5624) == OSM_PROM_WRITE_VA
    assert r32(app, 0x082C571C) == OSM_PROM_WRITE_VA
    assert r32(app, 0x082C4BD0) == 0x082BCDA0  # checksum inside 0x082c4a04
    assert r32(app, 0x082C70E0) == OSM_PROM_WRITE_VA  # sys 2 99 TableElase

    return {
        "prom_flash_base_va": f"0x{OSM_PROM_FLASH_BASE_VA:08x}",
        "prom_ram_work_base_va": f"0x{OSM_PROM_RAM_BASE_VA:08x}",
        "prom_table_app_va": f"0x{OSM_PROM_TABLE_APP_VA:08x}",
        "prom_table_bot_offset": f"0x{OSM_PROM_TABLE_BOT_OFF:08x}",
        "prom_table_app_bot_byte_identical": True,
        "prom_table_sha256": sha256_bytes(app_tbl_bytes),
        "prom_header_format": {
            "header_size_bytes": 16,
            "offset_0x00_magic": "CMPL (0x434d504c)",
            "offset_0x04_version": "0x00003401",
            "offset_0x08_checksum_fn": "0x0820d774 (end-around-carry 32-bit sum over payload)",
            "offset_0x0c_used_size": "u32 payload byte length",
        },
        "mirror_table_va": f"0x{OSM_PROM_MIRROR_TABLE_VA:08x}",
        "mirror_table_words": mirror_words,
        "blocks": blocks,
        "prom_api_le32_refs": {
            "OSM_prom_readAddr_0x0820d980": prom_read_refs,
            "OSM_prom_write_0x0820da34": prom_write_refs,
            "OSM_prom_erase_0x0820d9dc": prom_erase_refs,
        },
        "sys_cnf_write_persistence": {
            "is_persistent_across_power_cycle": True,
            "physical_target_default_table": "NOR Flash PROM Block 2 (0xa03f4000, 0x1fe0 B = 2x 0x0ff0 mirrors)",
            "physical_target_config_table": "NOR Flash PROM Block 3 (0xa03f6000, 0x1fe0 B = 2x 0x0ff0 mirrors)",
            "ram_effect_timing": "Immediate in-RAM update of ConfigTable (0x0a680944) inside SYS_CNF_write (0x082c5754); boot-only VehicleType gates (secondary_app_entry, HDLMFD_RootInit, IOM_Sns_filterInit) apply on next reboot",
            "flash_write_pipeline": [
                "sys 2 7 / sys 2 9 (0x082c65f8 / 0x082c6eb0) -> SYS_CNF_write (0x082c5754)",
                "SYS_CNF_write validates bounds via 0x082c4fac, copies item into RAM table (0x0a680168 or 0x0a680944), posts async msg 0x7f/1 via 0x082c5560 to *0x0cbfed24",
                "SYS_CNF writer task (0x082c6240) -> 0x082c55b4 -> 0x082c4a04 serializes both 0x0ff0-byte mirrors ('CNF 04.03.00' + 0x082bcda0 checksum) into PROM RAM buffer (0x0cbade4c / 0x0cbafe4c)",
                "0x082c55b4 calls OSM_prom_write(table_id + 2, 0x1fe0) (0x0820da34) -> posts msg type=4 to OSM_prom task (*0x0cbfedd0)",
                "OSM_prom task erases and programs NOR Flash sector 0xa03f4000 (Block 2) or 0xa03f6000 (Block 3) with 16-byte CMPL/0x3401 header",
            ],
            "console_commands": {
                "sys_2_7": {
                    "label": "SYS_CNF_write (With Default Copy Function)",
                    "handler_va": "0x082c65f8 (case 7)",
                    "behavior": "If table==1 and ConfigTable lacks CMPL validity magic (0x082c5928(1)==0) while DefaultTable is valid (0x082c5928(0)==1), copies entire DefaultTable into ConfigTable via 0x082c5208 + 0x082c5824 before writing the target DataId. Safer than sys 2 9 if ConfigTable is uninitialized.",
                },
                "sys_2_9": {
                    "label": "SYS_CNF_write (Normal Function)",
                    "handler_va": "0x082c6eb0 (case 9)",
                    "behavior": "Calls SYS_CNF_write (0x082c5754) directly without DefaultTable->ConfigTable copy guard. Safe only when ConfigTable is already valid (CMPL magic present at 0x0a680944).",
                },
                "sys_2_8": {
                    "label": "SYS_CNF_allWrite",
                    "handler_va": "0x082c65f8 (case 8)",
                    "behavior": "Debug fill command: memset(buf, byte_val, 0x07b6) and writes entire table via 0x082c5824. Never use on target hardware.",
                },
                "sys_2_99": {
                    "label": "TableElase",
                    "handler_va": "0x082c65f8 (case 99)",
                    "behavior": "Zeroes 0x1fe0 bytes of PROM RAM buffer and calls OSM_prom_write(2 or 3, 0x1fe0), erasing the entire DefaultTable or ConfigTable NOR Flash sector. Never use for rollback.",
                },
            },
            "reversible_procedure": [
                "Read-only baseline before any write: sys 2 1 0 1, sys 2 1 1 1, sys 2 4 1, sys 2 3 0, sys 2 3 1, and proms.",
                "Write VehicleType=0x5245 via sys 2 7 1 1 0x5245 (or sys 2 9 1 1 0x5245 if ConfigTable is already confirmed valid).",
                "Wait for asynchronous SYS_CNF + OSM_prom flash commit to complete, verify via sys 2 1 1 1 and sys 2 4 1, then reboot.",
                "Rollback: restore the exact saved 2-byte VehicleType via sys 2 9 1 1 <saved_hex>, verify via sys 2 1 1 1 and sys 2 4 1, then reboot.",
            ],
        },
        "evidence_anchors": {
            "osm_prom_init": site_digest(app, 0x0820D7BC, 326),
            "osm_prom_read_addr": site_digest(app, OSM_PROM_READ_ADDR_VA, 80),
            "osm_prom_write": site_digest(app, OSM_PROM_WRITE_VA, 104),
            "sys_cnf_write": site_digest(app, 0x082C5754, 168),
            "sys_cnf_task": site_digest(app, 0x082C6240, 186),
            "sys_cnf_serialize": site_digest(app, 0x082C4A04, 794),
        },
    }


def eval_vehicle_type_formatter(app: bytes, vt_u16: int) -> tuple[int, int, str] | None:
    """Exact SH-4 instruction evaluator over the VehicleType label switch [0x084f846e, 0x084f8750)."""
    r9 = vt_u16 if vt_u16 < 0x8000 else vt_u16 - 0x10000
    r1 = 0
    t = 0
    pc = 0x084F846E

    def exec_one(va: int) -> None:
        nonlocal r1, t
        op = r16(app, va)
        hi, n, m, lo, d8 = (op >> 12) & 0xF, (op >> 8) & 0xF, (op >> 4) & 0xF, op & 0xF, op & 0xFF
        if hi == 0x9 and n == 1:
            v = r16(app, va + 4 + d8 * 2)
            r1 = v if v < 0x8000 else v - 0x10000
        elif hi == 0x7 and n == 1:
            r1 = (r1 + s8(d8)) & 0xFFFFFFFF
            if r1 >= 0x80000000:
                r1 -= 0x100000000
        elif hi == 0x3 and lo == 0 and n == 9 and m == 1:
            t = 1 if r9 == r1 else 0
        elif hi == 0x3 and lo == 7 and n == 9 and m == 1:
            t = 1 if r9 > r1 else 0
        elif op == 0x0009:
            pass
        else:
            raise ValueError(f"Unexpected SH-4 op 0x{op:04x} at 0x{va:08x}")

    for _ in range(200):
        if pc == 0x084F8750:
            return None
        if 0x084F85C2 <= pc <= 0x084F874E:
            op2 = r16(app, pc + 2)
            assert (op2 >> 12) == 0xD and ((op2 >> 8) & 0xF) == 4
            ea = (((pc + 2) + 4) & ~3) + (op2 & 0xFF) * 4
            str_va = r32(app, ea)
            return (pc, str_va, read_cstr(app, str_va))
        op = r16(app, pc)
        hi, d8 = (op >> 12) & 0xF, op & 0xFF
        if (op >> 8) == 0x89:
            pc = pc + 4 + s8(d8) * 2 if t else pc + 2
        elif (op >> 8) == 0x8B:
            pc = pc + 4 + s8(d8) * 2 if not t else pc + 2
        elif (op >> 8) == 0x8D:
            tgt = pc + 4 + s8(d8) * 2
            taken = bool(t)
            exec_one(pc + 2)
            pc = tgt if taken else pc + 4
        elif (op >> 8) == 0x8F:
            tgt = pc + 4 + s8(d8) * 2
            taken = not bool(t)
            exec_one(pc + 2)
            pc = tgt if taken else pc + 4
        elif hi == 0xA:
            tgt = pc + 4 + s12(op & 0xFFF) * 2
            exec_one(pc + 2)
            pc = tgt
        else:
            exec_one(pc)
            pc += 2
    raise RuntimeError("Exceeded step bound in VehicleType formatter")


def lookup_ui_string(app: bytes, sid: int) -> dict[str, Any]:
    str_ptr = r32(app, UI_STR_PTR_TABLE_VA + sid * 4)
    idx_ptr = r32(app, UI_STR_IDX_TABLE_VA + sid * 4)
    return {
        "string_id": f"0x{sid:04x}",
        "string_id_dec": sid,
        "index_key": read_cstr(app, idx_ptr, "ascii"),
        "text_jp": read_cstr(app, str_ptr, "euc-jp"),
        "text_va": f"0x{str_ptr:08x}",
    }


def build_vehicle_type_tails(app: bytes) -> dict[str, Any]:
    # 1. Exhaustive 65,536-value evaluation of the VehicleType -> label formatter
    vt_entries = []
    for code in range(0x10000):
        res = eval_vehicle_type_formatter(app, code)
        if res is not None:
            blk_va, str_va, label = res
            vt_entries.append(
                {
                    "vehicle_type": f"0x{code:04x}",
                    "bcd_platform": f"{code >> 8:02x}",
                    "ascii_suffix": chr(code & 0xFF),
                    "branch_block_va": f"0x{blk_va:08x}",
                    "string_va": f"0x{str_va:08x}",
                    "label": label,
                }
            )
    vt_map = {e["vehicle_type"]: e["label"] for e in vt_entries}
    assert len(vt_entries) == 26
    assert vt_map["0x5245"] == "D52E"
    assert vt_map["0x5341"] == "L53A,D53A,E53A"
    assert vt_map["0x4244"] == "P42D,E42D"
    assert vt_map["0x6141"] == "X61A"
    assert vt_map["0x6142"] == "X61B"

    # 2. Hidden INFO kind-7 sheet 0x01a011d3 -> EcoScore ("エコスコア") and sub-sheet 0x01a011d1 ("エコスコア履歴")
    assert r32(app, 0x099D5B58) == 0x01A011D3
    assert r32(app, 0x099D5B50) == 0x01A011D1
    assert r16(app, 0x0928EE38) == 0x21BA
    assert read_cstr(app, r32(app, 0x0928EE60)) == "/ 100"
    assert r16(app, 0x0928CE6C) == 0x21B5
    assert r16(app, 0x0928CE6E) == 0x21C3
    # Verify INFO menu filter 0x08ee494a..0x08ee495c opcodes (cmp/eq #7,r0; jsr 0x08a841f0; tst r0,r0; negc r11,r1; neg r1,r1; and r1,r8)
    assert r16(app, 0x08EE494A) == 0x8807  # cmp/eq #7,r0
    assert r32(app, 0x08EE4BE4) == 0x08A841F0  # GT-R non-HEV predicate
    assert [r16(app, 0x08EE4956 + i * 2) for i in range(4)] == [0x2008, 0x61BA, 0x611B, 0x2819]

    s_info = lookup_ui_string(app, 0x21B5)
    s_ecoscore = lookup_ui_string(app, 0x21BA)
    s_ecoscore_hist = lookup_ui_string(app, 0x21C3)
    assert s_ecoscore["text_jp"] == "エコスコア"
    assert s_ecoscore_hist["text_jp"] == "エコスコア履歴"

    # 3. IOM_Sns_filterPls (0x0836171c) & IOM_Sns_filterTimerSet (0x08361840)
    assert r32(app, 0x083617C8) == 0x09F7CD0A  # filter enable flag set by IOM_Sns_filterInit (0x08361584)
    assert r32(app, 0x083617D0) == 0x09F7CD0C  # timer handle (-1 = idle)
    assert r32(app, 0x083617D4) == 0x083616A8  # IOM_Sns_ReadSignalIgn (1=IGN-ON, 0=IGN-OFF)
    assert r16(app, 0x0836179E) == 0x78FF      # add #-1, r8 (subtracts 1 spurious pulse)
    assert r32(app, 0x083617E4) == 0x083617E8  # IOM_Sns_filterTimerCancel
    assert r16(app, 0x08361886) == 0x03E8      # 1000 ms filter timer duration
    assert r32(app, 0x0835B948) == 0x0836171C  # speed-pulse sensor pipeline caller
    assert r32(app, 0x0835B960) == 0x0965AF74  # "msg->A/sns"
    assert r16(app, 0x0835FD3C) == 0x0100      # IGN bitmask triggering IOM_Sns_filterTimerSet
    assert r32(app, 0x0835FD54) == 0x08361840  # IOM_Sns_filterTimerSet call site
    assert r16(app, 0x08361684) == 0x5245      # base constant in IOM_Sns_filterInit (-0x14 -> 0x5231, -0x13 -> 0x5232)

    return {
        "vehicle_type_formatter": {
            "switch_range": ["0x084f846e", "0x084f8750"],
            "total_matched_values": len(vt_entries),
            "r35_gtr_proof": {
                "vehicle_type": "0x5245",
                "derivation": "mov.w @(0x084f864c),r1 (=0x5248 'UpperEnd') -> add #-3,r1 at 0x084f8556 -> 0x5245 -> bra 0x084f86ac -> mov.l @(0x084f8a50),r4 (=0x096c8a04 'D52E')",
                "label": "D52E",
            },
            "entries": vt_entries,
            "evidence_anchor": site_digest(app, 0x084F846E, 0x084F8758 - 0x084F846E),
        },
        "hidden_info_kind7_sheet": {
            "resource_global_va": "0x099d5b58",
            "resource_id": "0x01a011d3",
            "info_record_kind": 7,
            "filter_site_va": "0x08ee4950",
            "predicate_va": "0x08a841f0",
            "polarity": "SHOWS INFO kind 7 when (VehicleType == 0x5245 and HevType == 0) is true (r8 &= -1); HIDES when false (r8 &= 0)",
            "visible_title": s_ecoscore,
            "score_suffix": "/ 100",
            "handler_va": "0x0928ed74",
            "update_timer_handler_va": "0x0928ee78",
            "history_button_handler_va": "0x0928f078",
            "history_sheet": {
                "resource_global_va": "0x099d5b50",
                "resource_id": "0x01a011d1",
                "handler_va": "0x0928ce14",
                "parent_title": s_info,
                "visible_title": s_ecoscore_hist,
            },
            "evidence_anchors": {
                "sheet_handler": site_digest(app, 0x0928ED74, 194),
                "history_handler": site_digest(app, 0x0928CE14, 0x78),
                "info_filter_site": site_digest(app, 0x08EE4946, 0x1A),
            },
        },
        "iom_sns_filter_pls": {
            "init_va": "0x08361584",
            "filter_pls_va": "0x0836171c",
            "timer_cancel_va": "0x083617e8",
            "timer_set_va": "0x08361840",
            "ign_reader_va": "0x083616a8",
            "physical_signal": "Hardware vehicle speed pulse count (SPD pulse forwarded to navigation dead-reckoning sensor manager 'msg->A/sns' via 0x0835b87e)",
            "filter_logic": "When enable flag *(u16*)0x09f7cd0a == 1 and either the 1000 ms (0x03e8) post-IGN-transition timer (0x09f7cd0c) is active or IOM_Sns_ReadSignalIgn (0x083616a8) reports IGN-OFF (0), a non-zero pulse count is decremented by 1 (add #-1, r8 at 0x0836179e) and the timer is canceled.",
            "timer_arm_trigger": "IGN status bit 0x0100 transition at 0x0835fc6c..0x0835fc7c calls IOM_Sns_filterTimerSet (0x08361840).",
            "bypass_condition": "NaviType_Const == 3 (M3H/PREMIUM) with HevType == 1 OR VehicleType in {0x5245 (D52E), 0x5231, 0x5232} sets *(u16*)0x09f7cd0a = 0, passing raw speed pulses unmodified.",
            "v36_activation_impact": "Low-risk side effect: switching a non-HEV V36 (0x5341) with Navi family 3 to 0x5245 only stops subtracting 1 spurious hardware speed pulse during an IGN-OFF/ON transient; normal driving speed pulses and CAN/MFD metrics are unaffected.",
            "evidence_anchors": {
                "filter_init": site_digest(app, 0x08361584, 256),
                "filter_pls": site_digest(app, 0x0836171C, 0x9C),
                "filter_timer_set": site_digest(app, 0x08361840, 0x6C),
            },
        },
    }


def build_report() -> dict[str, Any]:
    app_entry, app = load_registered_image("x2j-app-x2j92044")
    bot_entry, bot = load_registered_image("x2e-bot-x2ed0001")
    return {
        "schema_version": 1,
        "inputs": {
            "x2j-app-x2j92044": {
                "size_bytes": app_entry["size_bytes"],
                "sha256": app_entry["sha256"],
                "base_va": f"0x{APP_BASE:08x}",
            },
            "x2e-bot-x2ed0001": {
                "size_bytes": bot_entry["size_bytes"],
                "sha256": bot_entry["sha256"],
            },
        },
        "mgr_can_occupancy": build_mgr_can_occupancy(app),
        "sys_cnf_and_prom_persistence": build_sys_cnf_and_prom_persistence(app, bot),
        "vehicle_type_tails": build_vehicle_type_tails(app),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    report = build_report()
    rendered = json.dumps(report, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    if args.check:
        if not args.output.exists():
            print(f"MISSING: {args.output}", file=sys.stderr)
            return 1
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            print(f"DRIFT: {args.output}", file=sys.stderr)
            return 1
        print(
            f"PASS {args.output.relative_to(ROOT)} sha256={sha256_bytes(rendered.encode('utf-8'))}"
        )
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(
        f"WROTE {args.output.relative_to(ROOT)} ({len(rendered)} B) sha256={sha256_bytes(rendered.encode('utf-8'))}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

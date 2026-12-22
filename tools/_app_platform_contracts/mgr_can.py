"""MGR_CAN handle occupancy and lifecycle contract verification."""

from __future__ import annotations

from typing import Any

from tools._app_platform_contracts.common import (
    MGR_CAN_COUNTER_VA,
    MGR_CAN_MAX_HANDLES,
    MGR_CAN_REGIST_DIAG_VA,
    MGR_CAN_REGIST_VA,
    MGR_CAN_TABLE_BASE_VA,
    SCPU_MAX_RX_GROUPS,
    find_le32,
    r16,
    r32,
    site_digest,
)

_EXPECTED_COUNTER_REFS = [0x08B3E59C, 0x08B3E7E0, 0x08B3E9EC]
_EXPECTED_REGIST_REFS = [
    0x0831B5B8,
    0x083370D8,
    0x08361418,
    0x08423C48,
    0x0861593C,
    0x08B3F200,
    0x08C46384,
    0x08C46418,
    0x08C465F4,
    0x08C46688,
    0x08C50544,
    0x08C5058C,
    0x08C505D0,
    0x08C75A00,
    0x08C75B28,
    0x08F627EC,
    0x0920838C,
    0x09238D18,
    0x09239E80,
    0x0923E090,
    0x092531DC,
    0x0925337C,
]
_EXPECTED_DIAG_REFS = [0x08615938, 0x08B3F45C]
_MFD_IDS = [
    0x002,
    0x180,
    0x280,
    0x292,
    0x2D5,
    0x2DE,
    0x354,
    0x355,
    0x551,
    0x580,
    0x59A,
    0x5C5,
]


def _verify_mgr_can_literal_refs(
    app: bytes,
) -> tuple[dict[str, list[str]], list[int], list[int]]:
    counter_refs = find_le32(app, MGR_CAN_COUNTER_VA)
    if counter_refs != _EXPECTED_COUNTER_REFS:
        raise ValueError(
            f"Unexpected handle counter refs: {[hex(x) for x in counter_refs]}"
        )

    table_refs: dict[str, list[str]] = {}
    for off in range(0, 0x20, 4):
        va = MGR_CAN_TABLE_BASE_VA + off
        hits = find_le32(app, va)
        if hits:
            for h in hits:
                if not (0x08B3E53C <= h < 0x08B3F600):
                    raise ValueError(
                        f"Unexpected MGR_CAN table ref outside manager at 0x{h:08x}"
                    )
            table_refs[f"0x{va:08x}"] = [f"0x{h:08x}" for h in hits]

    regist_refs = find_le32(app, MGR_CAN_REGIST_VA)
    regist_diag_refs = find_le32(app, MGR_CAN_REGIST_DIAG_VA)
    if regist_refs != _EXPECTED_REGIST_REFS:
        raise ValueError(
            f"MGR_CAN_Regist literal refs mismatch: {[hex(x) for x in regist_refs]}"
        )
    if regist_diag_refs != _EXPECTED_DIAG_REFS:
        raise ValueError(
            f"MGR_CAN_RegistDiag literal refs mismatch: {[hex(x) for x in regist_diag_refs]}"
        )
    return table_refs, regist_refs, regist_diag_refs


def _extract_subsystem_can_ids(app: bytes) -> dict[str, list[int]]:
    sgnl_ids = [r32(app, 0x09F76CE8 + i * 0x1C) for i in range(2)]
    assert sgnl_ids == [0x548, 0x558]

    iom_sw_id = r16(app, 0x083370B8)
    assert iom_sw_id == 0x58F

    sensor_id = r16(app, 0x08361408)
    assert sensor_id == 0x548

    lr_id = r16(app, 0x08423C32)
    assert lr_id == 0x5EA

    crm_ids = [r32(app, 0x09734570 + i * 0x28 + 8) for i in range(10)]
    crm_aircon_id = r16(app, 0x086158EE)
    crm_hev_id = r16(app, 0x086158F0)
    crm_diag_id = r16(app, 0x086158F2)
    assert crm_ids == [
        0x180,
        0x280,
        0x35D,
        0x421,
        0x54A,
        0x551,
        0x580,
        0x5C5,
        0x625,
        0x354,
    ]
    assert (crm_aircon_id, crm_hev_id, crm_diag_id) == (0x54A, 0x580, 0x421)

    # HMI_AVM speed RX/TX handlers at 0x08c462d0, 0x08c4639c, 0x08c46524, 0x08c4660c.
    avm_speed_rx = r16(app, 0x08C465CC)
    avm_speed_tx = r16(app, 0x08C46672)
    assert (avm_speed_rx, avm_speed_tx) == (0x286, 0x286)

    hev_offroad_ids = [
        r16(app, 0x08C759E6),
        r16(app, 0x08C759E8),
        r16(app, 0x08C759EA),
        r16(app, 0x08C75B0A),
        r16(app, 0x08C75B0C),
    ]
    assert hev_offroad_ids == [0x528, 0x50D, 0x1F9, 0x5E1, 0x245]

    roof_id = r16(app, 0x08F627B6)
    assert roof_id == 0x56A

    ipv_tx_ids = [r16(app, 0x09238CE4), *[r16(app, 0x09238CEA) + k for k in range(4)]]
    ipv_rx_ids = [r16(app, 0x09238CE6), r16(app, 0x09238CE8), r16(app, 0x09238CEC)]
    assert ipv_tx_ids == [0x544, 0x5B4, 0x5B5, 0x5B6, 0x5B7]
    assert ipv_rx_ids == [0x2B3, 0x355, 0x5EA]

    ipv_eco_ids = [r32(app, 0x0A1826C0 + i * 4) for i in range(2)]
    assert ipv_eco_ids == [0x580, 0x421]

    dsss_mode0 = [r32(app, 0x0A182788 + i * 4) for i in range(3)]
    dsss_mode1 = [r32(app, 0x0A182788 + 12 + i * 4) for i in range(3)]
    assert dsss_mode0 == [0x280, 0x35D, 0x180]
    assert dsss_mode1 == [0x280, 0x2DE, 0x181]

    isa_mode0 = [r32(app, 0x0A182A7C + i * 4) for i in range(3)]
    isa_mode1 = [r32(app, 0x0A182A7C + 12 + i * 4) for i in range(3)]
    assert isa_mode0 == [0x280, 0x35D, 0x180]
    assert isa_mode1 == [0x280, 0x2DE, 0x181]

    return {
        "sgnl_ids": sgnl_ids,
        "iom_sw_id": [iom_sw_id],
        "sensor_id": [sensor_id],
        "lr_id": [lr_id],
        "crm_ids": crm_ids,
        "avm_speed_rx": [avm_speed_rx],
        "avm_speed_tx": [avm_speed_tx],
        "hev_offroad_ids": hev_offroad_ids,
        "roof_id": [roof_id],
        "ipv_rx_ids": ipv_rx_ids,
        "ipv_tx_ids": ipv_tx_ids,
        "ipv_eco_ids": ipv_eco_ids,
        "dsss_mode0": dsss_mode0,
        "dsss_mode1": dsss_mode1,
        "isa_mode0": isa_mode0,
        "isa_mode1": isa_mode1,
    }


def _build_subsystems_list(ids: dict[str, list[int]]) -> list[dict[str, Any]]:
    return [
        {
            "subsystem": "SGNL_Mcan",
            "caller_va": "0x0831b494",
            "literal_vas": ["0x0831b5b8"],
            "api": "MGR_CAN_Regist",
            "bus": "M-CAN",
            "direction": "RX",
            "can_ids": [f"0x{x:03x}" for x in ids["sgnl_ids"]],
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
            "can_ids": [f"0x{ids['iom_sw_id'][0]:03x}"],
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
            "can_ids": [f"0x{ids['sensor_id'][0]:03x}"],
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
            "can_ids": [f"0x{ids['lr_id'][0]:03x}"],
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
            "can_ids": [f"0x{x:03x}" for x in ids["crm_ids"]],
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
            "can_ids": [f"0x{ids['avm_speed_rx'][0]:03x}"],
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
            "can_ids": [f"0x{ids['avm_speed_tx'][0]:03x}"],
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
            "can_ids": [f"0x{x:03x}" for x in ids["hev_offroad_ids"]],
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
            "can_ids": [f"0x{ids['roof_id'][0]:03x}"],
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
            "can_ids": [f"0x{x:03x}" for x in _MFD_IDS],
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
            "can_ids": [f"0x{x:03x}" for x in ids["ipv_rx_ids"] + ids["ipv_tx_ids"]],
            "rx_ids": [f"0x{x:03x}" for x in ids["ipv_rx_ids"]],
            "tx_ids": [f"0x{x:03x}" for x in ids["ipv_tx_ids"]],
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
            "can_ids": [f"0x{x:03x}" for x in ids["ipv_eco_ids"]],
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
            "can_ids": [f"0x{x:03x}" for x in ids["dsss_mode0"]],
            "alt_mode1_ids": [f"0x{x:03x}" for x in ids["dsss_mode1"]],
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
            "can_ids": [f"0x{x:03x}" for x in ids["isa_mode0"]],
            "alt_mode1_ids": [f"0x{x:03x}" for x in ids["isa_mode1"]],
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


def build_mgr_can_occupancy(app: bytes) -> dict[str, Any]:
    table_refs, regist_refs, regist_diag_refs = _verify_mgr_can_literal_refs(app)
    subsystems = _build_subsystems_list(_extract_subsystem_can_ids(app))

    accounted_lits = sorted(int(v, 16) for s in subsystems for v in s["literal_vas"])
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
            {
                "va": "0x08b3e59c",
                "function": "MGR_Can_Init (0x08b3e53c)",
                "access": "init to 1",
            },
            {
                "va": "0x08b3e7e0",
                "function": "MGR_Can_Regist (0x08b3e600)",
                "access": "check < 0x40 and increment",
            },
            {
                "va": "0x08b3e9ec",
                "function": "MGR_Can_RegistDiag (0x08b3e820)",
                "access": "check < 0x40 and increment",
            },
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
            "v36_with_0x5245_free_handles_lower_bound": MGR_CAN_MAX_HANDLES
            - total_handles_v36_gtr,
            "unique_vcan_rx_ids_all_options_count": len(all_vcan_rx_ids),
            "unique_vcan_rx_ids_all_options": all_vcan_rx_ids,
            "unique_vcan_rx_ids_v36_gtr_count": len(v36_gtr_vcan_rx_ids),
            "unique_vcan_rx_ids_v36_gtr": v36_gtr_vcan_rx_ids,
            "scpu_free_rx_groups_all_options": SCPU_MAX_RX_GROUPS
            - len(all_vcan_rx_ids),
            "scpu_free_rx_groups_v36_gtr": SCPU_MAX_RX_GROUPS
            - len(v36_gtr_vcan_rx_ids),
            "camera_guide_toggle_handle_leak_sites": ["0x08c50554", "0x08c50598"],
        },
        "evidence_anchors": {
            "mgr_can_regist": site_digest(app, MGR_CAN_REGIST_VA, 436),
            "mgr_can_regist_diag": site_digest(app, MGR_CAN_REGIST_DIAG_VA, 416),
            "crm_can_table": site_digest(app, 0x09734570, 10 * 0x28),
        },
    }

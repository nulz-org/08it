#!/usr/bin/env python3
"""Verify the MFD CAN subscriptions, decoders, and current-data bindings."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __package__:
    from .app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        pc_relative_long_literal_address,
        pc_relative_word_literal_address,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
else:
    from app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        pc_relative_long_literal_address,
        pc_relative_word_literal_address,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )


SCHEMA_VERSION = 1
VCAN_INIT_ADDRESS = 0x09208148
VCAN_INIT_SIZE = 342
VCAN_REGISTER_ADDRESS = 0x092082F4
VCAN_REGISTER_SIZE = 134
FRAME_COPY_ADDRESS = 0x092073BC
FRAME_COPY_SIZE = 28
CURRENT_DATA_BASE = 0x0EC45CB4
CURRENT_STATUS_BASE = 0x0EC44B0C
CURRENT_UPDATE_ADDRESS = 0x09201DB8
CURRENT_UPDATE_SIZE = 2312
GETVAL_ADDRESS = 0x0920ED04
GETVAL_SIZE = 138
GETVAL_SWITCH_ADDRESS = 0x0920F8E0
GETVAL_SWITCH_SIZE = 0x670


@dataclass(frozen=True)
class BitSegment:
    byte_index: int
    mask: int
    source_lsb: int
    destination_lsb: int


@dataclass(frozen=True)
class CurrentBinding:
    field: str
    offset: int
    request_id: int | None = None
    role: str = "direct"


@dataclass(frozen=True)
class SignalSpec:
    identifier: str
    diagnostic_name: str
    raw_bits: int
    segments: tuple[BitSegment, ...]
    signed: bool = False
    scale_bits: int = 0x3F800000
    offset_bits: int = 0x00000000
    scale_text: str = "1"
    offset_text: str = "0"
    unit: str = "unresolved"
    unit_evidence: str = "unresolved"
    category: str = "numeric"
    current_bindings: tuple[CurrentBinding, ...] = ()


@dataclass(frozen=True)
class SemanticString:
    address: int
    text: str


@dataclass(frozen=True)
class FrameSpec:
    identifier: str
    diagnostic_name: str
    can_id: int
    registration_type: int
    buffer_address: int
    id_load_address: int
    buffer_load_address: int
    helper_load_address: int
    call_address: int
    type_load_address: int
    getter_address: int
    getter_size: int
    reader_address: int
    reader_size: int
    length_guard_minimum: int
    error_string: SemanticString
    semantic_strings: tuple[SemanticString, ...]
    signals: tuple[SignalSpec, ...]
    immediate_id: bool = False


def seg(
    byte_index: int,
    mask: int = 0xFF,
    source_lsb: int = 0,
    destination_lsb: int = 0,
) -> BitSegment:
    return BitSegment(byte_index, mask, source_lsb, destination_lsb)


def bind(
    field: str,
    offset: int,
    request_id: int | None = None,
    role: str = "direct",
) -> CurrentBinding:
    return CurrentBinding(field, offset, request_id, role)


def signal(
    identifier: str,
    diagnostic_name: str,
    raw_bits: int,
    segments: tuple[BitSegment, ...],
    *,
    signed: bool = False,
    scale_bits: int = 0x3F800000,
    offset_bits: int = 0x00000000,
    scale_text: str = "1",
    offset_text: str = "0",
    unit: str = "unresolved",
    unit_evidence: str = "unresolved",
    category: str = "numeric",
    current_bindings: tuple[CurrentBinding, ...] = (),
) -> SignalSpec:
    return SignalSpec(
        identifier=identifier,
        diagnostic_name=diagnostic_name,
        raw_bits=raw_bits,
        segments=segments,
        signed=signed,
        scale_bits=scale_bits,
        offset_bits=offset_bits,
        scale_text=scale_text,
        offset_text=offset_text,
        unit=unit,
        unit_evidence=unit_evidence,
        category=category,
        current_bindings=current_bindings,
    )


FRAMES = (
    FrameSpec(
        "trq_ctrl_rn1",
        "ECM_TorqueControl_RN1",
        0x180,
        0x31,
        0x0C9D075C,
        0x09208158,
        0x0920815A,
        0x0920815C,
        0x09208160,
        0x09208162,
        0x0920493C,
        622,
        0x09207950,
        126,
        7,
        SemanticString(
            0x09F0635C,
            "VcanInfoGet_TrqCtrl_RN1 ERROR[HDLMFD_VCANINFO_ELSE]\n",
        ),
        (
            SemanticString(
                0x09F06408,
                "EngineRPM[0x%x]MeanEffectiveTorque[0x%x]RawSensor[0x%x]\n",
            ),
        ),
        (
            signal(
                "engine_rpm",
                "EngineRPM",
                16,
                (seg(0, destination_lsb=8), seg(1)),
                scale_bits=0x3E000000,
                scale_text="0.125",
                unit="rpm",
                unit_evidence="inferred from signal name",
                current_bindings=(
                    bind("eg_rpm[0]", 0x06, role="previous sample"),
                    bind("eg_rpm[1]", 0x08, 1, "current sample"),
                ),
            ),
            signal(
                "mean_effective_torque",
                "MeanEffectiveTorque",
                12,
                (seg(2, destination_lsb=4), seg(3, 0xF0, 4, 0)),
                scale_bits=0x3F000000,
                offset_bits=0xC3C80000,
                scale_text="0.5",
                offset_text="-400",
                current_bindings=(
                    bind("eg_trq[0]", 0x0A, role="previous sample"),
                    bind("eg_trq[1]", 0x0C, 2, "current sample"),
                ),
            ),
            signal(
                "raw_sensor",
                "RawSensor",
                10,
                (seg(5, destination_lsb=2), seg(6, 0xC0, 6, 0)),
                scale_bits=0x3E000000,
                scale_text="0.125",
                current_bindings=(
                    bind("open_accele_pedal[0]", 0x02, role="previous sample"),
                    bind("open_accele_pedal[1]", 0x04, 11, "current sample"),
                ),
            ),
        ),
    ),
    FrameSpec(
        "metmsg1",
        "METMSG1",
        0x2DE,
        0x31,
        0x0C9D13EC,
        0x09208172,
        0x09208174,
        0x09208176,
        0x0920817A,
        0x0920817C,
        0x09204C20,
        476,
        0x092079DC,
        126,
        8,
        SemanticString(0x09F06484, "VcanInfoGet_METMSG1 ERROR[HDLMFD_VCANINFO_ELSE]\n"),
        (SemanticString(0x09F06524, "DistanceToEmpty[0x%x]\n"),),
        (
            signal(
                "distance_to_empty",
                "DistanceToEmpty",
                16,
                (seg(6, destination_lsb=8), seg(7)),
                scale_bits=0x3DCCCCCD,
                scale_text="0.1",
                unit="destination-dependent distance unit",
                unit_evidence="inferred",
                current_bindings=(
                    bind("running_range[0]", 0x12, role="previous sample"),
                    bind("running_range[1]", 0x14, 26, "current sample"),
                ),
            ),
        ),
    ),
    FrameSpec(
        "bsc_info1",
        "CLUSTER_BasicInfo_1",
        0x280,
        0x30,
        0x0C9D1A3C,
        0x0920818C,
        0x0920818E,
        0x09208190,
        0x09208194,
        0x09208196,
        0x09204E60,
        522,
        0x09207A68,
        126,
        6,
        SemanticString(0x09F06554, "VcanInfoGet_BscInfo1 ERROR[HDLMFD_VCANINFO_ELSE]\n"),
        (
            SemanticString(
                0x09F065F8,
                "FuelGauge[0x%x]VehicleSpeed_CLUSTER_cpy[0x%x]\n",
            ),
        ),
        (
            signal(
                "fuel_gauge_cluster",
                "FuelGauge",
                10,
                (seg(1), seg(2, 0xC0, 6, 8)),
                current_bindings=(bind("fuel_gauge_meter", 0x42),),
            ),
            signal(
                "vehicle_speed_cluster_copy",
                "VehicleSpeed_CLUSTER_cpy",
                16,
                (seg(4, destination_lsb=8), seg(5)),
                scale_bits=0x3C23D70A,
                scale_text="0.01",
                unit="native vehicle-speed unit",
                unit_evidence="inferred",
                current_bindings=(bind("vcl_speed", 0x2C, 13),),
            ),
        ),
    ),
    FrameSpec(
        "vcl_dynam02",
        "VehicleDynamic02",
        0x292,
        0x31,
        0x0C9D208C,
        0x092081A6,
        0x092081A8,
        0x092081AA,
        0x092081AE,
        0x092081B0,
        0x092050CC,
        664,
        0x09207AF0,
        126,
        7,
        SemanticString(0x09F0665C, "VcanInfoGet_VclDynam02 ERROR[HDLMFD_VCANINFO_ELSE]\n"),
        (
            SemanticString(
                0x09F066FC,
                "LONG_ACC_02[0x%x]TRANS_ACC_02[0x%x]YawRate02[0x%x]PSS_02[0x%x]\n",
            ),
        ),
        (
            signal(
                "long_acc_02",
                "LONG_ACC_02",
                12,
                (seg(0, destination_lsb=4), seg(1, 0xF0, 4, 0)),
                scale_bits=0x3A83126F,
                offset_bits=0xC003126F,
                scale_text="0.001",
                offset_text="-2.048",
                unit="g",
                unit_evidence="inferred from signal name",
                current_bindings=(bind("g_force_accele", 0x34, 15),),
            ),
            signal(
                "trans_acc_02",
                "TRANS_ACC_02",
                12,
                (seg(1, 0x0F, 0, 8), seg(2)),
                scale_bits=0x3A83126F,
                offset_bits=0xC003126F,
                scale_text="0.001",
                offset_text="-2.048",
                unit="g",
                unit_evidence="inferred from signal name",
                current_bindings=(bind("g_force_corner", 0x36, 16),),
            ),
            signal(
                "yaw_rate_02",
                "YawRate02",
                12,
                (seg(3, destination_lsb=4), seg(4, 0xF0, 4, 0)),
                scale_bits=0x3DCCCCCD,
                offset_bits=0xC34CCCCD,
                scale_text="0.1",
                offset_text="-204.8",
                unit="angular-rate unit unresolved",
                current_bindings=(bind("yaw_rate", 0x38, 18),),
            ),
            signal(
                "pss_02",
                "PSS_02",
                8,
                (seg(6),),
                current_bindings=(bind("bk_fluid_press", 0x22, 9),),
            ),
        ),
    ),
    FrameSpec(
        "bsc_info2",
        "CLUSTER_BasicInfo_2",
        0x355,
        0x31,
        0x0C9D23BC,
        0x092081C0,
        0x092081C2,
        0x092081C4,
        0x092081C8,
        0x092081CA,
        0x092053E0,
        440,
        0x09207B7C,
        122,
        7,
        SemanticString(0x09F06784, "VcanInfoGet_BscInfo2 ERROR[HDLMFD_VCANINFO_ELSE]\n"),
        (SemanticString(0x09F06828, "MarketInformation[0x%x]\n"),),
        (
            signal(
                "market_information",
                "MarketInformation",
                8,
                (seg(6),),
                category="enum",
                current_bindings=(bind("unit_info", 0x30),),
            ),
        ),
    ),
    FrameSpec(
        "ecm_genstat",
        "ECM_GeneralStatus",
        0x551,
        0x31,
        0x0C9D250C,
        0x092081DA,
        0x092081DC,
        0x092081DE,
        0x092081E2,
        0x092081E4,
        0x092055D0,
        548,
        0x09207C00,
        126,
        6,
        SemanticString(0x09F0685C, "VcanInfoGet_ECM_GenStat ERROR[HDLMFD_VCANINFO_ELSE]\n"),
        (
            SemanticString(0x09F06908, "EngineCoolantTemp[0x%x]RequestedSpeed[0x%x]\n"),
            SemanticString(0x09F06938, "EngineStatusCpy[0x%x]ASCD[0x%x]\n"),
        ),
        (
            signal(
                "engine_coolant_temp_ecm",
                "EngineCoolantTemp",
                8,
                (seg(0),),
                offset_bits=0xC2200000,
                offset_text="-40",
                unit="deg C",
                unit_evidence="inferred",
                current_bindings=(bind("eg_coolant_temp_100", 0x18),),
            ),
            signal("requested_speed", "RequestedSpeed", 8, (seg(4),)),
            signal(
                "engine_status_copy",
                "EngineStatusCpy",
                2,
                (seg(5, 0x03),),
                category="enum",
            ),
            signal(
                "ascd",
                "ASCD",
                3,
                (seg(5, 0x70, 4, 0),),
                category="enum",
                current_bindings=(bind("actv_ascd", 0x3E),),
            ),
        ),
    ),
    FrameSpec(
        "ecm_to_itm",
        "ECM_to_ITM",
        0x580,
        0x30,
        0x0C9D265C,
        0x092081F4,
        0x092081F6,
        0x092081F8,
        0x092081FC,
        0x092081FE,
        0x0920585C,
        494,
        0x09207C88,
        126,
        2,
        SemanticString(0x09F069AC, "VcanInfoGet_ECM_to_ITM ERROR[HDLMFD_VCANINFO_ELSE]\n"),
        (SemanticString(0x09F06A4C, "FuelConsumptionFine[0x%x]EngineType[0x%x]\n"),),
        (
            signal(
                "fuel_consumption_fine",
                "FuelConsumptionFine",
                16,
                (seg(0, destination_lsb=8), seg(1)),
                scale_bits=0x3EA00000,
                scale_text="0.3125",
                current_bindings=(bind("fuel_consump_fine", 0x44, 20),),
            ),
            signal(
                "engine_type",
                "EngineType",
                2,
                (seg(2, 0x03),),
                category="enum",
            ),
        ),
    ),
    FrameSpec(
        "meter_mfdata1",
        "METER_MultiFunctionData1",
        0x59A,
        0x31,
        0x0C9D27AC,
        0x0920820E,
        0x09208210,
        0x09208212,
        0x09208216,
        0x09208218,
        0x09205AAC,
        678,
        0x09207D10,
        126,
        7,
        SemanticString(0x09F06AA4, "VcanInfoGet_METER_MFData1 ERROR[HDLMFD_VCANINFO_ELSE]\n"),
        (
            SemanticString(0x09F06B50, "ENG_OIL_TEMP[0x%x]ENG_OIL_PRESSURE[0x%x]\n"),
            SemanticString(0x09F06B7C, "Trans_oil_Press[0x%x]Trans_oil_Temp[0x%x]\n"),
            SemanticString(0x09F06BA8, "Display_Speed[0x%x]\n"),
        ),
        (
            signal(
                "engine_oil_temp",
                "ENG_OIL_TEMP",
                8,
                (seg(0),),
                offset_bits=0xC2480000,
                offset_text="-50",
                unit="deg C",
                unit_evidence="inferred",
                current_bindings=(bind("eg_oil_temp", 0x1A, 4),),
            ),
            signal(
                "engine_oil_pressure",
                "ENG_OIL_PRESSURE",
                8,
                (seg(1),),
                scale_bits=0x3B7C1DF3,
                offset_bits=0xBDC8B439,
                scale_text="0.003847",
                offset_text="-0.098",
                current_bindings=(bind("eg_oil_press", 0x1C, 5),),
            ),
            signal(
                "trans_oil_pressure",
                "Trans_oil_Press",
                6,
                (seg(2, 0xFC, 2, 0),),
                scale_bits=0x3DCCCCCD,
                scale_text="0.1",
                current_bindings=(bind("tm_oil_press", 0x20, 8),),
            ),
            signal(
                "trans_oil_temp",
                "Trans_oil_Temp",
                8,
                (seg(3),),
                offset_bits=0xC2200000,
                offset_text="-40",
                unit="deg C",
                unit_evidence="inferred",
                current_bindings=(bind("tm_oil_temp", 0x1E, 7),),
            ),
            signal(
                "display_speed",
                "Display_Speed",
                16,
                (seg(5, destination_lsb=8), seg(6)),
                scale_bits=0x3C23D70A,
                scale_text="0.01",
                unit="native vehicle-speed unit",
                unit_evidence="inferred",
                current_bindings=(bind("vcl_speed_index", 0x2E, 12),),
            ),
        ),
    ),
    FrameSpec(
        "lwsout",
        "LWSOUT",
        0x002,
        0x31,
        0x0C9D343C,
        0x0920822C,
        0x09208228,
        0x0920822A,
        0x0920822E,
        0x09208230,
        0x09205DD8,
        818,
        0x09207D98,
        126,
        2,
        SemanticString(0x09F06C34, "VcanInfoGet_LWSOUT ERROR[HDLMFD_VCANINFO_ELSE]\n"),
        (
            SemanticString(0x09F06CC8, "SteeringAngle[0x%x]SteeringAngleVelocity[0x%x]\n"),
            SemanticString(0x09F06CF8, "Testbit[%d][%d][%d][%d][%d][%d][%d][%d]\n"),
            SemanticString(0x09F06D24, "CheckSumofthisID[%d]MessageCounter[%d]\n"),
        ),
        (
            signal(
                "steering_angle",
                "SteeringAngle",
                16,
                (seg(0), seg(1, destination_lsb=8)),
                signed=True,
                scale_bits=0x3DCCCCCD,
                scale_text="0.1",
                unit="deg",
                unit_evidence="inferred",
                current_bindings=(
                    bind("rudder_strg[0]", 0x0E, role="previous sample"),
                    bind("rudder_strg[1]", 0x10, 17, "current sample"),
                ),
            ),
            signal(
                "steering_angle_velocity",
                "SteeringAngleVelocity",
                8,
                (seg(2),),
                scale_bits=0x40800000,
                scale_text="4",
                unit="deg/s",
                unit_evidence="inferred",
            ),
            signal("testbit5", "Testbit5", 1, (seg(3, 0x80, 7, 0),), category="flag"),
            signal("testbit4", "Testbit4", 1, (seg(3, 0x40, 6, 0),), category="flag"),
            signal("testbit3", "Testbit3", 1, (seg(3, 0x20, 5, 0),), category="flag"),
            signal("testbit2", "Testbit2", 1, (seg(3, 0x10, 4, 0),), category="flag"),
            signal("testbit1", "Testbit1", 1, (seg(3, 0x08, 3, 0),), category="flag"),
            signal(
                "initial_set_flag",
                "InitialSetFlag",
                1,
                (seg(3, 0x04, 2, 0),),
                category="flag",
            ),
            signal(
                "calibration_flag",
                "CaribrationFlag",
                1,
                (seg(3, 0x02, 1, 0),),
                category="flag",
            ),
            signal(
                "steering_sensor_fail_flag",
                "SteeringSensorFailFlag",
                1,
                (seg(3, 0x01),),
                category="flag",
            ),
            signal(
                "checksum",
                "CheckSumofthisID",
                4,
                (seg(4, 0xF0, 4, 0),),
                category="integrity",
            ),
            signal(
                "message_counter",
                "MessageCounter",
                4,
                (seg(4, 0x0F),),
                category="counter",
            ),
        ),
        immediate_id=True,
    ),
    FrameSpec(
        "clst_mffastdata1",
        "CLUSTER_MultiFunctionFastData1",
        0x2D5,
        0x31,
        0x0C9D3A8C,
        0x09208240,
        0x09208242,
        0x09208244,
        0x09208248,
        0x0920824A,
        0x0920619C,
        650,
        0x09207E24,
        126,
        7,
        SemanticString(
            0x09F06D80,
            "VcanInfoGet_CLST_MFFastData1 ERROR[HDLMFD_VCANINFO_ELSE]\n",
        ),
        (
            SemanticString(
                0x09F06E38,
                "BOOST_pressure[0x%x]ATCVT_RangeIndication[0x%x]GearShift[0x%x]\n",
            ),
            SemanticString(
                0x09F06E78,
                "METER_TrqDstriRation[0x%x]FuelGauge[0x%x]EngineCoolantTemp[0x%x]\n",
            ),
        ),
        (
            signal(
                "boost_pressure",
                "BOOST_pressure",
                8,
                (seg(0),),
                current_bindings=(bind("boost_press", 0x26, 6),),
            ),
            signal(
                "range_indication",
                "ATCVT_RangeIndication",
                5,
                (seg(2, 0x3E, 1, 0),),
                category="enum",
                current_bindings=(bind("gear_pos", 0x28),),
            ),
            signal(
                "gear_shift_refused",
                "RGB_GearShiftRefused",
                1,
                (seg(2, 0x01),),
                category="flag",
                current_bindings=(bind("gear_shift", 0x2A),),
            ),
            signal(
                "torque_distribution_ratio",
                "METER_TrqDstriRation",
                8,
                (seg(3),),
                scale_bits=0x3F000000,
                scale_text="0.5",
                unit="percent",
                unit_evidence="inferred",
                current_bindings=(bind("frt_trq_ratio", 0x32, 14),),
            ),
            signal(
                "fuel_gauge_mfd",
                "FuelGauge",
                10,
                (seg(4, 0x03, 0, 8), seg(5)),
                current_bindings=(bind("fuel_gauge", 0x40, 25),),
            ),
            signal(
                "engine_coolant_temp_cluster",
                "EngineCoolantTemp",
                8,
                (seg(6),),
                offset_bits=0xC2200000,
                offset_text="-40",
                unit="deg C",
                unit_evidence="inferred",
                current_bindings=(bind("eg_coolant_temp_20", 0x16, 3),),
            ),
        ),
    ),
    FrameSpec(
        "brake_gendata",
        "Brake_GeneralData",
        0x354,
        0x31,
        0x0C9D3DBC,
        0x0920825A,
        0x0920825C,
        0x0920825E,
        0x09208262,
        0x09208264,
        0x09206494,
        486,
        0x09207EAC,
        126,
        7,
        SemanticString(0x09F06F44, "VcanInfoGet_Brake_GenData ERROR[HDLMFD_VCANINFO_ELSE]\n"),
        (SemanticString(0x09F06FF0, "ESPStateLamp[0x%x]ABSinRegulation[0x%x]\n"),),
        (
            signal(
                "esp_state_lamp",
                "ESPStateLamp",
                3,
                (seg(0, 0xE0, 5, 0),),
                category="enum",
                current_bindings=(bind("actv_vdc", 0x3A),),
            ),
            signal(
                "abs_in_regulation",
                "ABSinRegulation",
                1,
                (seg(2, 0x40, 6, 0),),
                category="flag",
                current_bindings=(bind("actv_abs", 0x3C),),
            ),
        ),
    ),
    FrameSpec(
        "clst_genstat",
        "CLUSTER_GeneralStatus",
        0x5C5,
        0x31,
        0x0C9D3F0C,
        0x09208274,
        0x09208276,
        0x09208278,
        0x0920827C,
        0x0920827E,
        0x092066D4,
        488,
        0x09207F34,
        126,
        1,
        SemanticString(0x09F07044, "VcanInfoGet_CLST_GenStat ERROR[HDLMFD_VCANINFO_ELSE]\n"),
        (SemanticString(0x09F070F0, "FuelLow_84[0x%x]DistanceTotalizer_84[0x%x]\n"),),
        (
            signal(
                "fuel_low_84",
                "FuelLow_84",
                1,
                (seg(0, 0x20, 5, 0),),
                category="flag",
                current_bindings=(bind("fuel_propelled", 0x46),),
            ),
            signal(
                "distance_totalizer_84",
                "DistanceTotalizer_84",
                24,
                (
                    seg(1, destination_lsb=16),
                    seg(2, destination_lsb=8),
                    seg(3),
                ),
            ),
        ),
    ),
)


def address_offset(mapping: AddressMap, address: int, width: int = 1) -> int:
    return mapping.address_to_offset(address, width)


def code_record(
    data: bytes,
    mapping: AddressMap,
    address: int,
    size_bytes: int,
) -> dict[str, Any]:
    offset = address_offset(mapping, address, size_bytes)
    code = data[offset : offset + size_bytes]
    return {
        "address": hex32(address),
        "file_offset": hex_offset(offset),
        "size_bytes": size_bytes,
        "sha256": hashlib.sha256(code).hexdigest(),
    }


def expect_u16(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: int,
    description: str,
) -> int:
    value = read_u16(data, address_offset(mapping, address, 2))
    if value != expected:
        raise AppImageError(
            f"{description} mismatch at {hex32(address)}: "
            f"expected 0x{expected:04x}, got 0x{value:04x}"
        )
    return value


def expect_u32(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: int,
    description: str,
) -> int:
    value = read_u32(data, address_offset(mapping, address, 4))
    if value != expected:
        raise AppImageError(
            f"{description} mismatch at {hex32(address)}: "
            f"expected {hex32(expected)}, got {hex32(value)}"
        )
    return value


def expect_c_string(
    data: bytes,
    mapping: AddressMap,
    item: SemanticString,
) -> dict[str, Any]:
    encoded = item.text.encode("ascii") + b"\x00"
    offset = address_offset(mapping, item.address, len(encoded))
    if data[offset : offset + len(encoded)] != encoded:
        raise AppImageError(f"string mismatch at {hex32(item.address)}")
    return {
        "ascii": item.text,
        "address": hex32(item.address),
        "file_offset": hex_offset(offset),
    }


def resolve_pc_word_load(
    data: bytes,
    mapping: AddressMap,
    address: int,
    register: int,
) -> tuple[int, int, int]:
    opcode = read_u16(data, address_offset(mapping, address, 2))
    if opcode & 0xF000 != 0x9000 or (opcode >> 8) & 0xF != register:
        raise AppImageError(f"expected SH-4 mov.w at {hex32(address)}")
    literal_address = pc_relative_word_literal_address(address, opcode)
    value = read_u16(data, address_offset(mapping, literal_address, 2))
    return opcode, literal_address, value


def resolve_pc_long_load(
    data: bytes,
    mapping: AddressMap,
    address: int,
    register: int,
) -> tuple[int, int, int]:
    opcode = read_u16(data, address_offset(mapping, address, 2))
    if opcode & 0xF000 != 0xD000 or (opcode >> 8) & 0xF != register:
        raise AppImageError(f"expected SH-4 mov.l at {hex32(address)}")
    literal_address = pc_relative_long_literal_address(address, opcode)
    value = read_u32(data, address_offset(mapping, literal_address, 4))
    return opcode, literal_address, value


def verify_registration(
    data: bytes,
    mapping: AddressMap,
    frame: FrameSpec,
) -> dict[str, Any]:
    if frame.immediate_id:
        id_opcode = expect_u16(
            data,
            mapping,
            frame.id_load_address,
            0xE400 | frame.can_id,
            f"{frame.identifier} immediate CAN ID",
        )
        id_record: dict[str, Any] = {
            "instruction_address": hex32(frame.id_load_address),
            "opcode": f"0x{id_opcode:04x}",
            "source": "immediate",
            "value": f"0x{frame.can_id:03x}",
        }
    else:
        id_opcode, id_literal, can_id = resolve_pc_word_load(
            data,
            mapping,
            frame.id_load_address,
            9,
        )
        if can_id != frame.can_id:
            raise AppImageError(f"{frame.identifier} CAN ID mismatch")
        id_record = {
            "instruction_address": hex32(frame.id_load_address),
            "opcode": f"0x{id_opcode:04x}",
            "source": "word literal",
            "literal_address": hex32(id_literal),
            "value": f"0x{can_id:03x}",
        }

    buffer_opcode, buffer_literal, buffer_value = resolve_pc_long_load(
        data,
        mapping,
        frame.buffer_load_address,
        6,
    )
    if buffer_value != frame.buffer_address:
        raise AppImageError(f"{frame.identifier} subscription buffer mismatch")

    helper_opcode, helper_literal, helper_value = resolve_pc_long_load(
        data,
        mapping,
        frame.helper_load_address,
        1,
    )
    if helper_value != VCAN_REGISTER_ADDRESS:
        raise AppImageError(f"{frame.identifier} registration helper mismatch")

    expect_u16(
        data,
        mapping,
        frame.call_address,
        0x410B,
        f"{frame.identifier} registration call",
    )
    type_opcode = expect_u16(
        data,
        mapping,
        frame.type_load_address,
        0xE500 | frame.registration_type,
        f"{frame.identifier} registration type",
    )
    return {
        "can_id_load": id_record,
        "subscription_type": f"0x{frame.registration_type:02x}",
        "buffer_load": {
            "instruction_address": hex32(frame.buffer_load_address),
            "opcode": f"0x{buffer_opcode:04x}",
            "literal_address": hex32(buffer_literal),
            "value": hex32(buffer_value),
        },
        "helper_load": {
            "instruction_address": hex32(frame.helper_load_address),
            "opcode": f"0x{helper_opcode:04x}",
            "literal_address": hex32(helper_literal),
            "value": hex32(helper_value),
        },
        "call_address": hex32(frame.call_address),
        "type_opcode": f"0x{type_opcode:04x}",
    }


def float32(bits: int) -> float:
    return struct.unpack(">f", bits.to_bytes(4, "big"))[0]


def extract_raw(signal_spec: SignalSpec, payload: bytes) -> int:
    raw = 0
    for item in signal_spec.segments:
        if item.byte_index >= len(payload):
            raise AppImageError(
                f"payload is too short for {signal_spec.identifier}: "
                f"need byte {item.byte_index}"
            )
        component = (payload[item.byte_index] & item.mask) >> item.source_lsb
        raw |= component << item.destination_lsb
    if raw >= 1 << signal_spec.raw_bits:
        raise AppImageError(f"raw value exceeds {signal_spec.raw_bits} bits")
    if signal_spec.signed and raw & (1 << (signal_spec.raw_bits - 1)):
        raw -= 1 << signal_spec.raw_bits
    return raw


def decode_signal(signal_spec: SignalSpec, payload: bytes) -> tuple[int, float]:
    raw = extract_raw(signal_spec, payload)
    value = raw * float32(signal_spec.scale_bits) + float32(signal_spec.offset_bits)
    return raw, value


def maximum_referenced_byte(frame: FrameSpec) -> int:
    return max(
        item.byte_index
        for signal_spec in frame.signals
        for item in signal_spec.segments
    )


def signal_record(signal_spec: SignalSpec) -> dict[str, Any]:
    return {
        "id": signal_spec.identifier,
        "diagnostic_name": signal_spec.diagnostic_name,
        "category": signal_spec.category,
        "raw": {
            "bits": signal_spec.raw_bits,
            "signed": signal_spec.signed,
            "segments": [
                {
                    "byte_index": item.byte_index,
                    "mask": f"0x{item.mask:02x}",
                    "source_lsb": item.source_lsb,
                    "destination_lsb": item.destination_lsb,
                }
                for item in signal_spec.segments
            ],
        },
        "engineering_conversion": {
            "formula": (
                f"raw * {signal_spec.scale_text} + {signal_spec.offset_text}"
            ),
            "scale_float32_hex": f"0x{signal_spec.scale_bits:08x}",
            "offset_float32_hex": f"0x{signal_spec.offset_bits:08x}",
            "unit": signal_spec.unit,
            "unit_evidence": signal_spec.unit_evidence,
        },
        "current_data_bindings": [
            {
                "field": item.field,
                "offset": f"0x{item.offset:02x}",
                "request_id": item.request_id,
                "role": item.role,
            }
            for item in signal_spec.current_bindings
        ],
    }


def frame_record(
    data: bytes,
    mapping: AddressMap,
    frame: FrameSpec,
) -> dict[str, Any]:
    max_byte = maximum_referenced_byte(frame)
    required_length = max_byte + 1
    return {
        "id": frame.identifier,
        "diagnostic_name": frame.diagnostic_name,
        "can_id": f"0x{frame.can_id:03x}",
        "registration": verify_registration(data, mapping, frame),
        "getter": code_record(data, mapping, frame.getter_address, frame.getter_size),
        "reader": code_record(
            data,
            mapping,
            frame.reader_address,
            frame.reader_size,
        ),
        "identified_by": expect_c_string(data, mapping, frame.error_string),
        "semantic_strings": [
            expect_c_string(data, mapping, item)
            for item in frame.semantic_strings
        ],
        "length_contract": {
            "accepted_minimum_bytes": frame.length_guard_minimum,
            "maximum_referenced_byte_index": max_byte,
            "required_bytes_for_all_references": required_length,
            "guard_covers_all_references": (
                frame.length_guard_minimum >= required_length
            ),
            "short_tail_behavior": (
                "The local eight-byte payload buffer is cleared before the reader "
                "copies exactly the received length. Missing accepted tail bytes "
                "therefore decode as zero."
            ),
        },
        "signals": [signal_record(item) for item in frame.signals],
    }


def validate_specs() -> None:
    ids = [frame.can_id for frame in FRAMES]
    if len(ids) != 12 or len(set(ids)) != len(ids):
        raise AppImageError("MFD CAN frame set must contain 12 unique IDs")
    for frame in FRAMES:
        signal_ids = [item.identifier for item in frame.signals]
        if len(signal_ids) != len(set(signal_ids)):
            raise AppImageError(f"duplicate signal ID in {frame.identifier}")
        for item in frame.signals:
            if item.raw_bits <= 0 or item.raw_bits > 32:
                raise AppImageError(f"invalid raw width for {item.identifier}")
            for part in item.segments:
                if part.mask < 1 or part.mask > 0xFF:
                    raise AppImageError(f"invalid mask for {item.identifier}")
                if part.source_lsb < 0 or part.destination_lsb < 0:
                    raise AppImageError(f"invalid shift for {item.identifier}")


def analyze_mfd_can(
    path: Path,
    record: dict[str, Any],
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> dict[str, Any]:
    validate_specs()
    data, actual_sha256 = verify_input(path, record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    expect_u32(
        data,
        mapping,
        0x092020EC,
        CURRENT_DATA_BASE,
        "current-data base literal",
    )
    expect_u32(
        data,
        mapping,
        0x092020F0,
        CURRENT_STATUS_BASE,
        "current-status base literal",
    )
    expect_u32(
        data,
        mapping,
        0x0920FAF4,
        CURRENT_DATA_BASE,
        "HDLMFD_Getval current-data base literal",
    )
    expect_u32(
        data,
        mapping,
        0x0920FAF8,
        CURRENT_STATUS_BASE,
        "HDLMFD_Getval current-status base literal",
    )
    frames = [frame_record(data, mapping, frame) for frame in FRAMES]
    incomplete_guards = [
        item["can_id"]
        for item in frames
        if not item["length_contract"]["guard_covers_all_references"]
    ]
    decoded_signals = [signal_spec for frame in FRAMES for signal_spec in frame.signals]
    bound_signals = [item for item in decoded_signals if item.current_bindings]
    direct_request_signals = [
        item
        for item in decoded_signals
        if any(binding.request_id is not None for binding in item.current_bindings)
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
        },
        "mapping_base_address": hex32(mapping.base_address),
        "vcan_initialization": {
            "function": code_record(data, mapping, VCAN_INIT_ADDRESS, VCAN_INIT_SIZE),
            "registration_helper": code_record(
                data,
                mapping,
                VCAN_REGISTER_ADDRESS,
                VCAN_REGISTER_SIZE,
            ),
            "registration_count": len(frames),
            "decoded_signal_count": len(decoded_signals),
        },
        "buffer_contract": {
            "frame_copy_function": code_record(
                data,
                mapping,
                FRAME_COPY_ADDRESS,
                FRAME_COPY_SIZE,
            ),
            "length_semantics": (
                "The reader returns a byte count and the shared copy function copies "
                "exactly that many bytes into a previously cleared eight-byte buffer."
            ),
            "getter_return_codes": {
                "0": "no unread ring record",
                "1": "frame decoded",
                "2": "received length below the getter guard",
                "3": "ring metadata status differs from 0x33",
                "4": "null output pointer",
            },
            "accepted_truncated_frame_ids": incomplete_guards,
            "truncation_effect": (
                "Accepted missing tail bytes are decoded as zero, not read beyond the "
                "cleared local buffer."
            ),
        },
        "frames": frames,
        "current_data_path": {
            "base_address": hex32(CURRENT_DATA_BASE),
            "status_base_address": hex32(CURRENT_STATUS_BASE),
            "update_function": code_record(
                data,
                mapping,
                CURRENT_UPDATE_ADDRESS,
                CURRENT_UPDATE_SIZE,
            ),
            "getval_dispatch": code_record(
                data,
                mapping,
                GETVAL_ADDRESS,
                GETVAL_SIZE,
            ),
            "getval_numeric_switch_region": code_record(
                data,
                mapping,
                GETVAL_SWITCH_ADDRESS,
                GETVAL_SWITCH_SIZE,
            ),
            "bound_signal_count": len(bound_signals),
            "direct_numeric_request_signal_count": len(direct_request_signals),
            "binding_scope": (
                "Bindings list direct writes performed by the 20 ms MFD update path. "
                "A null request ID means that no request in the verified numeric "
                "HDLMFD_Getval cases 1 through 31 directly selects that field."
            ),
        },
        "interpretation_limits": [
            "This report proves static behavior for one exact APP.BIN hash.",
            (
                "Diagnostic conversions prove the compiled arithmetic but do not by "
                "themselves prove physical units; inferred units are marked."
            ),
            (
                "NoticeType and manager behavior are reported separately by the CAN "
                "manager verifier. Physical SCPU bus mapping, source ECU topology, "
                "transmit periods, and timeout thresholds remain unresolved."
            ),
            (
                "The report does not prove that an R35 signal is present or compatible "
                "on the owned V36 bus."
            ),
            (
                "No CAN frame was transmitted and no firmware, configuration, storage "
                "medium, or target hardware was modified."
            ),
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the expected APP.BIN size and SHA-256",
    )
    parser.add_argument(
        "--manifest-path",
        default=DEFAULT_MANIFEST_PATH,
        help=f"logical manifest path (default: {DEFAULT_MANIFEST_PATH})",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        record = load_manifest_record(args.manifest, args.manifest_path)
        report = analyze_mfd_can(args.app, record, args.manifest_path)
        if args.output:
            write_report(args.output, report)
        else:
            json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
    except AppImageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

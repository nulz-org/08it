"""Static APP.BIN verification and evidence report generation for MFD storage contracts."""

from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING, TypedDict

from tools._app_mfd_storage_and_extensibility.constants import (
    APP_RUNTIME_BASE,
    DEFAULT_APP_PATH,
    EXPECTED_APP_SHA256,
    FILE_LIST_MAX_TIME,
    FILE_LIST_MAX_TRV,
    FILE_LIST_RAM_STRIDE,
    GPS_ARCSEC_SCALE,
    MFD_TOTAL_CONTENT_COUNT,
    MFD_TOTAL_SCENE_COUNT,
    MTRINFO_CUSTOM_SCENE_COUNT,
    MTRINFO_PALETTES_PER_SCENE,
    MTRINFO_SIZE,
    PALETTE_NAMES,
    ROOT,
    SCHEMA_VERSION,
    TIME_MAX_TICKS_10MS,
    TIME_RECORD_SIZE,
    TIME_VIEW_MAX_TAIL_RECORDS,
    TLOG_BATCH_SAMPLES,
    TLOG_DOUBLE_BUF_TOTAL,
    TLOG_FLUSH_THRESHOLD,
    TLOG_HEADER_SIZE,
    TLOG_MAX_SAMPLES,
    TLOG_METADATA_SIZE,
    TLOG_PREFIX_SIZE,
    TLOG_RING_CAPACITY,
    TLOG_SAMPLE_SIZE,
)
from tools.app_image import AddressMap, read_u32

if TYPE_CHECKING:
    from pathlib import Path


class _SampleFieldSpec(TypedDict):
    offset: str
    size: int
    type: str
    name: str
    source: str


_TLOG_SAMPLE_FIELDS: tuple[_SampleFieldSpec, ...] = (
    {
        "offset": "0x00",
        "size": 4,
        "type": "u32",
        "name": "tick_10ms",
        "source": "0x09370340 (10 ms tick, cached at 0x0ec45cb4 + 0xf80)",
    },
    {
        "offset": "0x04",
        "size": 4,
        "type": "u8[4]",
        "name": "lap_time_mark",
        "source": "0x0ec45cb4 + 0xf78 (section_time HH,MM,SS,CC; filled by 0x09210f58 on separator)",
    },
    {
        "offset": "0x08",
        "size": 2,
        "type": "u16",
        "name": "lap_separator",
        "source": "0 normal sample; 1=START, 2=STOP, 3=MARKER, 9=END via 0x09210f58",
    },
    {
        "offset": "0x0a",
        "size": 2,
        "type": "u16",
        "name": "eg_rpm_0",
        "source": "0x0ec45cb4 + 0x06 (0x180 EngineRPM sample 0)",
    },
    {
        "offset": "0x0c",
        "size": 2,
        "type": "u16",
        "name": "open_accele_pedal_0",
        "source": "0x0ec45cb4 + 0x02 (0x180 RawSensor sample 0)",
    },
    {
        "offset": "0x0e",
        "size": 2,
        "type": "s16",
        "name": "rudder_strg_0",
        "source": "0x0ec45cb4 + 0x0e (0x002 SteeringAngle sample 0)",
    },
    {
        "offset": "0x10",
        "size": 2,
        "type": "u16",
        "name": "eg_rpm_1",
        "source": "0x0ec45cb4 + 0x08 (0x180 EngineRPM sample 1)",
    },
    {
        "offset": "0x12",
        "size": 2,
        "type": "u16",
        "name": "open_accele_pedal_1",
        "source": "0x0ec45cb4 + 0x04 (0x180 RawSensor sample 1)",
    },
    {
        "offset": "0x14",
        "size": 2,
        "type": "s16",
        "name": "rudder_strg_1",
        "source": "0x0ec45cb4 + 0x10 (0x002 SteeringAngle sample 1)",
    },
    {
        "offset": "0x16",
        "size": 2,
        "type": "u16",
        "name": "eg_coolant_temp_20",
        "source": "0x0ec45cb4 + 0x16 (0x2d5 EngineCoolantTemp)",
    },
    {
        "offset": "0x18",
        "size": 2,
        "type": "u16",
        "name": "g_force_accele",
        "source": "0x0ec45cb4 + 0x34 (0x292 LONG_ACC_02)",
    },
    {
        "offset": "0x1a",
        "size": 2,
        "type": "u16",
        "name": "g_force_corner",
        "source": "0x0ec45cb4 + 0x36 (0x292 TRANS_ACC_02)",
    },
    {
        "offset": "0x1c",
        "size": 2,
        "type": "u16",
        "name": "boost_press",
        "source": "0x0ec45cb4 + 0x26 (0x2d5 BOOST_pressure)",
    },
    {
        "offset": "0x1e",
        "size": 2,
        "type": "u16",
        "name": "gear_pos",
        "source": "0x0ec45cb4 + 0x28 (0x2d5 ATCVT_RangeIndication)",
    },
    {
        "offset": "0x20",
        "size": 2,
        "type": "u16",
        "name": "bk_fluid_press",
        "source": "0x0ec45cb4 + 0x22 (0x292 PSS_02)",
    },
    {
        "offset": "0x22",
        "size": 2,
        "type": "u16",
        "name": "vcl_speed_index",
        "source": "0x0ec45cb4 + 0x2e (0x59a Display_Speed)",
    },
    {
        "offset": "0x24",
        "size": 2,
        "type": "u16",
        "name": "eg_oil_temp",
        "source": "0x0ec45cb4 + 0x1a (0x59a ENG_OIL_TEMP)",
    },
    {
        "offset": "0x26",
        "size": 2,
        "type": "u16",
        "name": "tm_oil_temp",
        "source": "0x0ec45cb4 + 0x1e (0x59a Trans_oil_Temp)",
    },
    {
        "offset": "0x28",
        "size": 2,
        "type": "s16",
        "name": "eco_level",
        "source": "0x0ec45cb4 + 0x64 (eco_level)",
    },
    {
        "offset": "0x2a",
        "size": 2,
        "type": "u16",
        "name": "reserved_zero",
        "source": "constant 0",
    },
    {
        "offset": "0x2c",
        "size": 4,
        "type": "f32",
        "name": "gps_speed",
        "source": "0x0ec45cb4 + 0x88 (GPSInfo + 0x18)",
    },
    {
        "offset": "0x30",
        "size": 4,
        "type": "f32",
        "name": "gps_direct",
        "source": "0x0ec45cb4 + 0x8c (GPSInfo + 0x1c)",
    },
    {
        "offset": "0x34",
        "size": 4,
        "type": "u32",
        "name": "gps_dimension",
        "source": "0x0ec45cb4 + 0x84 (GPSInfo + 0x14)",
    },
    {
        "offset": "0x38",
        "size": 4,
        "type": "s32",
        "name": "gps_latitude_raw",
        "source": "0x0ec45cb4 + 0x90 (GPSInfo + 0x20, 1/512 arcsec = deg * 1,843,200)",
    },
    {
        "offset": "0x3c",
        "size": 4,
        "type": "s32",
        "name": "gps_longitude_raw",
        "source": "0x0ec45cb4 + 0x94 (GPSInfo + 0x24, 1/512 arcsec = deg * 1,843,200)",
    },
    {
        "offset": "0x40",
        "size": 4,
        "type": "s32",
        "name": "gps_altitude_raw",
        "source": "0x0ec45cb4 + 0x98 (GPSInfo + 0x28)",
    },
)


def _u16(data: bytes, am: AddressMap, va: int) -> int:
    off = am.address_to_offset(va)
    return int(struct.unpack_from("<H", data, off)[0])


def _u32(data: bytes, am: AddressMap, va: int) -> int:
    return read_u32(data, am.address_to_offset(va))


def _cstr(data: bytes, am: AddressMap, va: int) -> str | None:
    if va == 0:
        return None
    off = am.address_to_offset(va)
    end = data.index(0, off)
    return data[off:end].decode("ascii")


def _region_digest(
    data: bytes, am: AddressMap, va: int, size: int
) -> dict[str, object]:
    off = am.address_to_offset(va)
    chunk = data[off : off + size]
    return {
        "va": f"0x{va:08x}",
        "file_offset": f"0x{off:08x}",
        "size_bytes": size,
        "sha256": hashlib.sha256(chunk).hexdigest(),
    }


def _verify_file_descriptors(data: bytes, am: AddressMap) -> list[dict[str, object]]:
    descriptors: list[dict[str, object]] = []
    for idx in range(16):
        base = 0x09F0CD24 + idx * 0x24
        words = [_u32(data, am, base + k * 4) for k in range(9)]
        descriptors.append(
            {
                "index": idx,
                "drive": words[0],
                "kind": words[1],
                "dir_path": _cstr(data, am, words[2]),
                "temp_name": _cstr(data, am, words[3]),
                "temp_path": _cstr(data, am, words[4]),
                "prefix": _cstr(data, am, words[5]),
                "list_ram_va": f"0x{words[6]:08x}",
                "record_size_bytes": words[7],
                "file_offset_bytes": words[8],
            }
        )
    assert descriptors[0]["record_size_bytes"] == TLOG_HEADER_SIZE
    assert descriptors[1]["record_size_bytes"] == TLOG_METADATA_SIZE
    assert descriptors[1]["file_offset_bytes"] == TLOG_HEADER_SIZE
    assert descriptors[2]["record_size_bytes"] == TLOG_SAMPLE_SIZE
    assert descriptors[3]["record_size_bytes"] == TIME_RECORD_SIZE
    assert descriptors[10]["record_size_bytes"] == 0x1144
    assert descriptors[11]["temp_path"] == "/USER/MFD/MTR/MTRINFO.dat"
    assert descriptors[13]["list_ram_va"] == "0x0c9e6a70"
    assert descriptors[14]["list_ram_va"] == "0x0c9e8a54"
    assert descriptors[15]["list_ram_va"] == "0x0c9eaa38"
    assert FILE_LIST_RAM_STRIDE == 0x0C9E8A54 - 0x0C9E6A70
    assert FILE_LIST_RAM_STRIDE == 0x0C9EAA38 - 0x0C9E8A54
    return descriptors


def _verify_default_scenes(data: bytes, am: AddressMap) -> list[dict[str, object]]:
    default_scenes: list[dict[str, object]] = []
    scene_ids: list[int] = []
    for row in range(MFD_TOTAL_SCENE_COUNT):
        base = 0x0A170880 + row * 0x20
        words = [_u32(data, am, base + k * 4) for k in range(8)]
        scene_id = words[0]
        scene_ids.append(scene_id)
        default_scenes.append(
            {
                "table_row": row,
                "va": f"0x{base:08x}",
                "scene_id": scene_id,
                "persisted_in_mtrinfo": 1 <= scene_id <= MTRINFO_CUSTOM_SCENE_COUNT,
                "palettes": words[1:],
            }
        )
    assert sorted(scene_ids) == list(range(1, MFD_TOTAL_SCENE_COUNT + 1))
    return default_scenes


def _verify_mtrinfo_and_tlog_literals(data: bytes, am: AddressMap) -> None:
    # MTRINFO.dat literals (0x091e5730, 0x091e5904, 0x091e5a98, 0x091e7040)
    assert _u32(data, am, 0x091E5848) == 0x0C821DFC
    assert _u32(data, am, 0x091E584C) == 0x0A170880
    assert _u32(data, am, 0x091E5854) == 0x0C829FD0
    assert _u32(data, am, 0x091E5A60) == 0x0C829FD4
    assert _u32(data, am, 0x091E5A68) == 0x091E5A98
    assert _u16(data, am, 0x091E5A52) == 0x119E
    assert _u32(data, am, 0x091E70C8) == 0x0C829FD4
    assert _u32(data, am, 0x091E70CC) == 0x0C821DFC
    assert _u32(data, am, 0x091E70D4) == 0x092F3880  # __sdivsi3 for active_scene % 11
    assert _u32(data, am, 0x091E70D8) == 0x091E66E8  # set active scene
    assert _u32(data, am, 0x091E70DC) == 0x091E9170  # set Nismo mode
    assert _u32(data, am, 0x091E70E0) == 0x091E9134  # set LapLogSw
    assert _u32(data, am, 0x091E70E4) == 0x0A170CE8  # MFD ready flag

    # TLOG literals and limits
    assert _u32(data, am, 0x092107EC) == TLOG_DOUBLE_BUF_TOTAL
    assert _u32(data, am, 0x092107F4) == 0x0EC46DC0
    assert _u32(data, am, 0x09210C04) == 0x0EC45CB4
    assert _u32(data, am, 0x09210C08) == 0x0EC68538
    assert _u32(data, am, 0x09210C0C) == 0x09370340
    assert _u16(data, am, 0x09210BFC) == 0x0F7C
    assert _u16(data, am, 0x09210BFE) == 0x0088
    assert _u16(data, am, 0x09210C00) == TLOG_RING_CAPACITY - 2  # 998
    assert _u16(data, am, 0x09210CBC) == TLOG_RING_CAPACITY  # 1000
    assert _u16(data, am, 0x09210CBE) == TLOG_FLUSH_THRESHOLD - 1  # 949
    assert _u16(data, am, 0x09210CC0) == TLOG_BATCH_SAMPLES  # 900
    assert _u32(data, am, 0x092113E4) == 0x0EC46DC0
    assert _u32(data, am, 0x092113E8) == 0x000109A8
    assert _u16(data, am, 0x092113E2) == 0x0428
    assert _u16(data, am, 0x09210F1E) == 0x0080
    assert _u16(data, am, 0x09211142) == 0x0F78
    assert _u32(data, am, 0x09212C1C) == TLOG_MAX_SAMPLES - 1  # 179,999
    assert _u32(data, am, 0x092102E0) == int(GPS_ARCSEC_SCALE)


def _verify_polling_dividers(data: bytes, am: AddressMap) -> list[dict[str, int]]:
    polling_dividers: list[dict[str, int]] = []
    for idx in range(MFD_TOTAL_CONTENT_COUNT):
        base = 0x0A170B6C + idx * 8
        cid = _u32(data, am, base)
        div = _u32(data, am, base + 4)
        assert cid == idx
        polling_dividers.append({"internal_content_id": cid, "divider": div})
    return polling_dividers


def _verify_time_and_clear_all(
    data: bytes, am: AddressMap
) -> tuple[str | None, str | None, dict[str, str | None]]:
    assert _u32(data, am, 0x0921062C) == TIME_MAX_TICKS_10MS - 1
    assert _u32(data, am, 0x09210634) == TIME_MAX_TICKS_10MS
    assert _u32(data, am, 0x09210638) == 360000
    assert _u16(data, am, 0x0921061E) == 6000
    csv_header = _cstr(data, am, _u32(data, am, 0x0921A128))
    csv_date_fmt = _cstr(data, am, _u32(data, am, 0x0921A130))
    csv_labels = {
        "1": _cstr(data, am, _u32(data, am, 0x0921A134)),
        "2": _cstr(data, am, _u32(data, am, 0x0921A138)),
        "3": _cstr(data, am, _u32(data, am, 0x0921A13C)),
        "9": _cstr(data, am, _u32(data, am, 0x0921A140)),
        "default": _cstr(data, am, _u32(data, am, 0x0921A144)),
    }
    assert csv_header == "Date,Clock,Button,Sect,Section Time,Total Time \n"
    assert csv_date_fmt == "%04d/%02d/%02d,%02d:%02d:%02d,"
    assert csv_labels == {
        "1": "START ,",
        "2": "STOP  ,",
        "3": "MARKER,",
        "9": "END   ,",
        "default": ",",
    }
    assert _cstr(data, am, 0x09F0D3EC) == "/USER/MFD"
    assert _cstr(data, am, 0x09F0D4F0) == "/MFD"
    return csv_header, csv_date_fmt, csv_labels


def _verified_regions(data: bytes, am: AddressMap) -> dict[str, dict[str, object]]:
    return {
        "hdlmfd_file_descriptors": _region_digest(data, am, 0x09F0CD24, 16 * 0x24),
        "default_scene_layout_table": _region_digest(data, am, 0x0A170880, 11 * 0x20),
        "input_value_table": _region_digest(data, am, 0x0A1709E0, 33 * 12),
        "polling_divider_table": _region_digest(data, am, 0x0A170B6C, 33 * 8),
        "mtrinfo_init_fn": _region_digest(data, am, 0x091E5730, 274),
        "mtrinfo_edit_save_fn": _region_digest(data, am, 0x091E5904, 334),
        "mtrinfo_sanitize_circuit_fn": _region_digest(data, am, 0x091E5A98, 98),
        "mtrinfo_restore_fn": _region_digest(data, am, 0x091E7040, 134),
        "file_size_check_read_fn": _region_digest(data, am, 0x09218E2C, 324),
        "tlog_sample_collect_fn": _region_digest(data, am, 0x09210A1C, 632),
        "tlog_metadata_init_fn": _region_digest(data, am, 0x09210DCC, 128),
        "tlog_lap_separator_fn": _region_digest(data, am, 0x09210F58, 486),
        "tlog_accum_flush_fn": _region_digest(data, am, 0x09211344, 148),
        "tlog_session_limit_fn": _region_digest(data, am, 0x09212AB8, 300),
        "time_record_build_fn": _region_digest(data, am, 0x09210920, 222),
        "time_csv_serializer_fn": _region_digest(data, am, 0x09219F68, 436),
    }


def _mtrinfo_contract(default_scenes: list[dict[str, object]]) -> dict[str, object]:
    return {
        "path": "/USER/MFD/MTR/MTRINFO.dat",
        "drive": 4,
        "descriptor_index": 11,
        "size_bytes": MTRINFO_SIZE,
        "ram_buffer_va": "0x0c829fd0",
        "active_layout_ram_va": "0x0c821dfc",
        "has_magic_or_checksum": False,
        "integrity_check": "Exact file size == 124 bytes in 0x09218e2c; non-zero size mismatch returns error 9, unlinks file, and recreates empty via 0x09218570.",
        "restore_rules": {
            "function": "0x091e7040",
            "active_scene_normalization": "active_scene % 11 (via __sdivsi3 0x092f3880)",
            "custom_scenes_copied": 4,
            "validates_content_ids": False,
            "nismo_laplog_gate": "LapLogSw forced to 0 unless nismo_mode == 1",
            "ready_flag_va": "0x0a170ce8",
        },
        "save_sanitization": {
            "function": "0x091e5a98",
            "caller": "0x091e5904",
            "cleared_content_id": 0x20,
            "replacement_content_id": 1,
            "reason": "Temporary Circuit mode (internal 32 / 0x20) is cleared to NONE (1) before 0x119e SAVE.",
        },
        "palette_names": list(PALETTE_NAMES),
        "default_scenes": default_scenes,
        "fields": [
            {"offset": "0x00", "size": 4, "type": "u32", "name": "active_scene"},
            {
                "offset": "0x04",
                "size": 28,
                "type": "u32[7]",
                "name": "custom_scene_1_palettes",
            },
            {
                "offset": "0x20",
                "size": 28,
                "type": "u32[7]",
                "name": "custom_scene_2_palettes",
            },
            {
                "offset": "0x3c",
                "size": 28,
                "type": "u32[7]",
                "name": "custom_scene_3_palettes",
            },
            {
                "offset": "0x58",
                "size": 28,
                "type": "u32[7]",
                "name": "custom_scene_4_palettes",
            },
            {"offset": "0x74", "size": 4, "type": "u32", "name": "nismo_mode"},
            {"offset": "0x78", "size": 4, "type": "u32", "name": "lap_log_sw"},
        ],
    }


def _tlog_contract() -> dict[str, object]:
    return {
        "temp_path": "/MFD/TLOG/TLOGTEMP.dat",
        "drive": 7,
        "descriptor_indices": [0, 1, 2],
        "header_size_bytes": TLOG_HEADER_SIZE,
        "metadata_size_bytes": TLOG_METADATA_SIZE,
        "prefix_size_bytes": TLOG_PREFIX_SIZE,
        "sample_size_bytes": TLOG_SAMPLE_SIZE,
        "sample_rate_hz": 50,
        "ring_buffer_va": "0x0ec68538",
        "ring_capacity_samples": TLOG_RING_CAPACITY,
        "flush_threshold_samples": TLOG_FLUSH_THRESHOLD,
        "batch_flush_samples": TLOG_BATCH_SAMPLES,
        "double_buffer_va": "0x0ec46dc0",
        "double_buffer_total_bytes": TLOG_DOUBLE_BUF_TOTAL,
        "double_buffer_slot_stride_bytes": 0x000109A8,
        "max_session_samples": TLOG_MAX_SAMPLES,
        "max_session_duration_seconds": TLOG_MAX_SAMPLES // 50,
        "max_file_size_bytes": TLOG_PREFIX_SIZE + TLOG_MAX_SAMPLES * TLOG_SAMPLE_SIZE,
        "max_session_error_code": 32,
        "gps_arcsec_scale": int(GPS_ARCSEC_SCALE),
        "header_and_metadata_fields": [
            {
                "offset": "0x000",
                "size": 4,
                "type": "u32",
                "name": "format_version",
                "source": "constant 1 written by 0x09210dcc at 0x0ec46dc0 + 0x08",
            },
            {
                "offset": "0x004",
                "size": 4,
                "type": "u32",
                "name": "reserved",
                "source": "zeroed by 0x0921078c",
            },
            {
                "offset": "0x008",
                "size": 2,
                "type": "u16",
                "name": "vcl_id",
                "source": "*(u16*)0x0ec45cb4 copied by 0x09210dcc",
            },
            {
                "offset": "0x00a",
                "size": 2,
                "type": "u16",
                "name": "pad",
                "source": "0",
            },
            {
                "offset": "0x00c",
                "size": 8,
                "type": "GpsDateTime",
                "name": "start_time_local",
                "source": "0x0ec45cb4 + 0x70 copied by 0x09210dcc",
            },
            {
                "offset": "0x014",
                "size": 128,
                "type": "u8[128]",
                "name": "cleared_block",
                "source": "bzero(..., 0x80) in 0x09210dcc",
            },
            {
                "offset": "0x094",
                "size": 908,
                "type": "u8[908]",
                "name": "metadata_tail",
                "source": "zeroed by bzero(0x0ec46dc0, 0x21778)",
            },
        ],
        "sample_fields": list(_TLOG_SAMPLE_FIELDS),
    }


def _time_and_list_contract(
    csv_header: str | None,
    csv_date_fmt: str | None,
    csv_labels: dict[str, str | None],
) -> dict[str, object]:
    return {
        "temp_path": "/USER/MFD/TIME/TIMETEMP.dat",
        "drive": 4,
        "descriptor_index": 3,
        "record_size_bytes": TIME_RECORD_SIZE,
        "max_ticks_10ms": TIME_MAX_TICKS_10MS,
        "view_tail_record_cap": TIME_VIEW_MAX_TAIL_RECORDS,
        "csv_serializer_va": "0x09219f68",
        "csv_header": csv_header,
        "csv_date_format": csv_date_fmt,
        "csv_button_labels": csv_labels,
        "csv_pads_newlines_to_4_byte_boundary": True,
        "record_fields": [
            {
                "offset": "0x00",
                "size": 4,
                "type": "u32",
                "name": "record_flag",
                "source": "constant 1 in 0x09210920",
            },
            {
                "offset": "0x04",
                "size": 8,
                "type": "GpsDateTime",
                "name": "gps_time_gmt",
                "source": "0x0ec45cb4 + 0x78 (read by 0x09219428)",
            },
            {
                "offset": "0x0c",
                "size": 8,
                "type": "GpsDateTime",
                "name": "gps_time_local",
                "source": "0x0ec45cb4 + 0x70",
            },
            {
                "offset": "0x14",
                "size": 2,
                "type": "u16",
                "name": "button",
                "source": "0x0ec45cb4 + 0xf76 (1=START, 2=STOP, 3=MARKER, 9=END)",
            },
            {
                "offset": "0x16",
                "size": 2,
                "type": "u16",
                "name": "sect",
                "source": "0x0ec45cb4 + 0xf74",
            },
            {
                "offset": "0x18",
                "size": 4,
                "type": "u8[4]",
                "name": "section_time",
                "source": "0x0ec45cb4 + 0xf78 (HH, MM, SS, CC)",
            },
            {
                "offset": "0x1c",
                "size": 4,
                "type": "u8[4]",
                "name": "total_time",
                "source": "0x0ec45cb4 + 0xf7c (HH, MM, SS, CC, cap 9:59:59'99)",
            },
        ],
        "directory_lists": {
            "format": "u32 count + count * char[32] NUL-terminated ASCII filenames",
            "ram_stride_bytes": FILE_LIST_RAM_STRIDE,
            "timelist": {
                "path": "/USER/MFD/CTL/TIMELIST.dat",
                "ram_va": "0x0c9e6a70",
                "max_entries": FILE_LIST_MAX_TIME,
            },
            "trv1list": {
                "path": "/USER/MFD/CTL/TRV1LIST.dat",
                "ram_va": "0x0c9e8a54",
                "max_entries": FILE_LIST_MAX_TRV,
            },
            "trv2list": {
                "path": "/USER/MFD/CTL/TRV2LIST.dat",
                "ram_va": "0x0c9eaa38",
                "max_entries": FILE_LIST_MAX_TRV,
            },
        },
    }


def _extensibility_bounds(polling_dividers: list[dict[str, int]]) -> dict[str, object]:
    return {
        "content_id_count": MFD_TOTAL_CONTENT_COUNT,
        "scene_count": MFD_TOTAL_SCENE_COUNT,
        "persisted_custom_scene_count": MTRINFO_CUSTOM_SCENE_COUNT,
        "palettes_per_scene": MTRINFO_PALETTES_PER_SCENE,
        "polling_dividers": polling_dividers,
        "can_add_new_metric_id_as_data_only": False,
        "metric_id_hardcoded_sites": [
            "0x091e4518: 31-entry switch table in MFD_HMI_retrieveMetric (internal 2..32)",
            "0x091efd9c: 33-entry switch table in widget draw dispatcher (internal 0..32)",
            "0x0a1709e0: 33 * 12 = 396 B Input Value table directly adjacent to 0x0a170b6c",
            "0x0a170b6c: 33 * 8 = 264 B polling divider table with < 0x21 loop in 0x091e6f98",
            "0x0a172dd0 / 0x0a173274: 10-entry gauge scale and resource tables",
        ],
        "can_add_new_scene_without_breaking_mtrinfo": False,
        "scene_count_hardcoded_sites": [
            "0x0a170880: 11 * 32 = 352 B default layout table directly adjacent to 0x0a1709e0",
            "0x091e5730 / 0x091e5904: < 0xc (11 scenes) init/reset loops",
            "0x091e5b08: param_2 - 1U < 0xb range check",
            "0x091e7040: active_scene % 11 modulo on MTRINFO.dat restore",
            "0x09218e2c: strict 124-byte MTRINFO.dat size check (4 + 4*28 + 8)",
        ],
        "safe_repurpose_path": "Reuse existing content IDs via Input Value (0x0a1709e0) + MFM1/MFDP + pure-data Option A labels and scale tables (0x0a172dd0/0x09f0147c/0x0a173274); arrange widgets on Custom 1..4 inside standard 124-byte MTRINFO.dat.",
        "runtime_config_storage_policy": {
            "clear_all_handler": "0x09218344 (msg 0x11da)",
            "clear_all_deleted_roots": ["/USER/MFD", "/MFD"],
            "unsafe_roots": ["/USER/MFD/*", "/MFD/*"],
            "safe_usb_paths": [
                "/x/MFD1",
                "/x/MFDM",
                "/x/V36MFD/mfd-parameters.app.bin",
            ],
            "integrity_and_fallback": "Magic + exact size + CRC-32 + APP.BIN SHA-256 binding; fail-closed fallback leaves Input Value mode = 0 (native V-CAN).",
        },
    }


def build_evidence(app_path: Path = DEFAULT_APP_PATH) -> dict[str, object]:
    resolved = app_path if app_path.is_absolute() else (ROOT / app_path)
    data = resolved.read_bytes()
    app_sha256 = hashlib.sha256(data).hexdigest()
    if app_sha256 != EXPECTED_APP_SHA256:
        raise ValueError(
            f"APP.BIN SHA-256 mismatch: {app_sha256} != {EXPECTED_APP_SHA256}"
        )
    am = AddressMap(APP_RUNTIME_BASE, len(data))

    descriptors = _verify_file_descriptors(data, am)
    default_scenes = _verify_default_scenes(data, am)
    _verify_mtrinfo_and_tlog_literals(data, am)
    polling_dividers = _verify_polling_dividers(data, am)
    csv_header, csv_date_fmt, csv_labels = _verify_time_and_clear_all(data, am)
    assert sum(field["size"] for field in _TLOG_SAMPLE_FIELDS) == TLOG_SAMPLE_SIZE

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "image_id": "x2j-app-x2j92044",
            "app_path": str(DEFAULT_APP_PATH),
            "size_bytes": len(data),
            "sha256": app_sha256,
        },
        "verified_regions": _verified_regions(data, am),
        "file_descriptors": descriptors,
        "mtrinfo_contract": _mtrinfo_contract(default_scenes),
        "tlog_contract": _tlog_contract(),
        "time_and_list_contract": _time_and_list_contract(
            csv_header, csv_date_fmt, csv_labels
        ),
        "extensibility_and_runtime_config_bounds": _extensibility_bounds(
            polling_dividers
        ),
    }

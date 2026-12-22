"""Tests for X2J92044 MFD storage formats (MTRINFO.dat, TIME, TLOG) and extensibility bounds."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from tools.app_mfd_storage_and_extensibility import (
    DEFAULT_APP_PATH,
    DEFAULT_OUTPUT_PATH,
    FILE_LIST_RAM_STRIDE,
    GPS_ARCSEC_SCALE,
    MTRINFO_SIZE,
    TIME_RECORD_SIZE,
    TLOG_MAX_SAMPLES,
    TLOG_PREFIX_SIZE,
    TLOG_SAMPLE_SIZE,
    GpsDateTime,
    MtrInfoRecord,
    TimeRecord,
    TlogHeader,
    TlogSample,
    build_evidence,
    build_file_list,
    build_mtrinfo,
    build_time_records,
    build_tlog,
    format_time_csv,
    parse_file_list,
    parse_mtrinfo,
    parse_time_records,
    parse_tlog,
)

ROOT = Path(__file__).resolve().parents[1]


def test_evidence_matches_tracked_report() -> None:
    expected = json.loads(DEFAULT_OUTPUT_PATH.read_text(encoding="utf-8"))
    if (ROOT / DEFAULT_APP_PATH).exists():
        actual = build_evidence(DEFAULT_APP_PATH)
        assert actual == expected
    assert expected["mtrinfo_contract"]["size_bytes"] == MTRINFO_SIZE
    assert expected["tlog_contract"]["prefix_size_bytes"] == TLOG_PREFIX_SIZE
    assert expected["tlog_contract"]["sample_size_bytes"] == TLOG_SAMPLE_SIZE
    assert expected["tlog_contract"]["max_session_samples"] == TLOG_MAX_SAMPLES
    assert expected["tlog_contract"]["max_session_duration_seconds"] == 3600
    assert (
        expected["time_and_list_contract"]["directory_lists"]["ram_stride_bytes"]
        == FILE_LIST_RAM_STRIDE
    )
    assert (
        expected["extensibility_and_runtime_config_bounds"][
            "can_add_new_metric_id_as_data_only"
        ]
        is False
    )
    assert (
        expected["extensibility_and_runtime_config_bounds"][
            "can_add_new_scene_without_breaking_mtrinfo"
        ]
        is False
    )
    assert expected["extensibility_and_runtime_config_bounds"][
        "runtime_config_storage_policy"
    ]["clear_all_deleted_roots"] == ["/USER/MFD", "/MFD"]


def test_mtrinfo_roundtrip_restore_and_sanitize() -> None:
    rec = MtrInfoRecord(
        active_scene=14,
        custom_scenes=(
            (7, 0, 0, 3, 0, 0, 4),
            (0, 2, 3, 4, 10, 6, 5),
            (0x20, 0, 0, 1, 0, 0, 1),
            (0, 1, 1, 1, 1, 1, 0x20),
        ),
        nismo_mode=0,
        lap_log_sw=1,
    )
    raw = build_mtrinfo(rec, sanitize=False)
    assert len(raw) == MTRINFO_SIZE
    parsed = parse_mtrinfo(raw)
    assert parsed == rec

    restored = parsed.restore_effective()
    assert restored.active_scene == 3  # 14 % 11
    assert restored.lap_log_sw == 0  # forced to 0 when nismo_mode != 1

    sanitized_raw = build_mtrinfo(rec, sanitize=True)
    sanitized = parse_mtrinfo(sanitized_raw)
    assert sanitized.custom_scenes[2][0] == 1
    assert sanitized.custom_scenes[3][6] == 1

    with pytest.raises(ValueError, match="124"):
        parse_mtrinfo(raw[:-4])


def test_time_records_and_csv_padding() -> None:
    dt_gmt = GpsDateTime(2026, 12, 7, 4, 15, 30, 0)
    dt_loc = GpsDateTime(2026, 12, 7, 14, 15, 30, 0)
    recs = [
        TimeRecord(1, dt_gmt, dt_loc, 1, 0, (0, 0, 0, 0), (0, 0, 0, 0)),
        TimeRecord(1, dt_gmt, dt_loc, 3, 1, (0, 1, 23, 45), (0, 1, 23, 45)),
        TimeRecord(1, dt_gmt, dt_loc, 2, 2, (0, 1, 10, 5), (0, 2, 33, 50)),
        TimeRecord(1, dt_gmt, dt_loc, 9, 2, (0, 0, 0, 0), (0, 2, 33, 50)),
    ]
    blob = build_time_records(recs)
    assert len(blob) == len(recs) * TIME_RECORD_SIZE
    assert parse_time_records(blob) == recs

    csv_bytes = format_time_csv(recs, include_header=True)
    assert len(csv_bytes) % 4 == 0
    lines = csv_bytes.decode("ascii").splitlines()
    assert lines[0] == "Date,Clock,Button,Sect,Section Time,Total Time "
    assert lines[1] == "2026/12/07,14:15:30,START ,0000,00:00:00'00,00:00:00'00"
    assert lines[2] == "2026/12/07,14:15:30,MARKER,0001,00:01:23'45,00:01:23'45"
    assert lines[3] == "2026/12/07,14:15:30,STOP  ,0002,00:01:10'05,00:02:33'50"
    assert lines[4] == "2026/12/07,14:15:30,END   ,0002,00:00:00'00,00:02:33'50"

    with pytest.raises(ValueError, match="multiple"):
        parse_time_records(blob + b"\x00")


def test_tlog_roundtrip_and_gps_conversion() -> None:
    hdr = TlogHeader(
        format_version=1,
        reserved=0,
        vcl_id=0x5245,
        start_time_local=GpsDateTime(2026, 12, 7, 14, 20, 0, 0),
    )
    lat_raw = round(35.3717 * GPS_ARCSEC_SCALE)  # Fuji Speedway approx
    lon_raw = round(138.9267 * GPS_ARCSEC_SCALE)
    sample = TlogSample(
        tick_10ms=123456,
        lap_time_mark=(0, 1, 52, 34),
        lap_separator=3,
        eg_rpm_0=6400,
        open_accele_pedal_0=800,
        rudder_strg_0=-120,
        eg_rpm_1=6450,
        open_accele_pedal_1=810,
        rudder_strg_1=-115,
        eg_coolant_temp_20=130,
        g_force_accele=2048,
        g_force_corner=2300,
        boost_press=180,
        gear_pos=19,
        bk_fluid_press=40,
        vcl_speed_index=18500,
        eg_oil_temp=140,
        tm_oil_temp=125,
        eco_level=42,
        reserved_zero=0,
        gps_speed=51.25,
        gps_direct=270.5,
        gps_dimension=3,
        gps_latitude_raw=lat_raw,
        gps_longitude_raw=lon_raw,
        gps_altitude_raw=540,
    )
    blob = build_tlog(hdr, [sample])
    assert len(blob) == TLOG_PREFIX_SIZE + TLOG_SAMPLE_SIZE
    parsed_hdr, parsed_samples = parse_tlog(blob)
    assert parsed_hdr == hdr
    assert len(parsed_samples) == 1
    got = parsed_samples[0]
    assert got.tick_10ms == 123456
    assert got.lap_separator == 3
    assert got.rudder_strg_0 == -120
    assert got.eco_level == 42
    assert math.isclose(got.gps_latitude_deg, 35.3717, abs_tol=1e-5)
    assert math.isclose(got.gps_longitude_deg, 138.9267, abs_tol=1e-5)

    with pytest.raises(ValueError, match="short"):
        parse_tlog(blob[:100])
    with pytest.raises(ValueError, match="multiple"):
        parse_tlog(blob + b"\x00\x01")


def test_file_list_roundtrip() -> None:
    names = ["TIME_261207_141530_000_00.dat", "TIME_261207_142000_001_00.dat"]
    blob = build_file_list(names)
    assert len(blob) == 4 + len(names) * 32
    assert parse_file_list(blob) == names

    with pytest.raises(ValueError, match="Too many"):
        build_file_list(["a.dat"] * 11, max_entries=10)

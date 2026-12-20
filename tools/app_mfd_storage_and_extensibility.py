#!/usr/bin/env python3
"""Static verifier and binary codecs for X2J92044 MFD storage files and extensibility bounds.

Covers:
1. 124-byte /USER/MFD/MTR/MTRINFO.dat layout, restore rules (0x091e7040),
   save-time Circuit-mode clearing (0x091e5a98), and size-mismatch unlink (0x09218e2c).
2. /MFD/TLOG/TLOG*.dat binary format (8 B header + 1,048 B metadata + N * 68 B 50 Hz
   telemetry samples, 1,000-entry ring, 900-sample batch flush, 180,000-sample / 1-hour cap).
3. /USER/MFD/TIME/TIME*.dat 32-byte binary records, exact 0x09219f68 CSV serializer
   (including 4-byte newline padding), and TIMELIST/TRV1LIST/TRV2LIST.dat directory lists.
4. Hard-coded MFD extensibility bounds (33 content IDs, 11 scenes, 4 persisted custom scenes)
   and safe runtime configuration storage boundaries relative to 0x11da CLEAR_ALL.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.app_image import AddressMap, read_u32

SCHEMA_VERSION = 1
DEFAULT_APP_PATH = Path("work/hdd1-root/X2J/APP/APP.BIN")
DEFAULT_OUTPUT_PATH = ROOT / "refs" / "app-mfd-storage-extensibility-evidence.json"

EXPECTED_APP_SHA256 = "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
APP_RUNTIME_BASE = 0x08002000

MTRINFO_SIZE = 124
MTRINFO_CUSTOM_SCENE_COUNT = 4
MTRINFO_PALETTES_PER_SCENE = 7
MFD_TOTAL_SCENE_COUNT = 11
MFD_TOTAL_CONTENT_COUNT = 33

TLOG_HEADER_SIZE = 8
TLOG_METADATA_SIZE = 0x418  # 1,048 bytes
TLOG_PREFIX_SIZE = TLOG_HEADER_SIZE + TLOG_METADATA_SIZE  # 0x420 = 1,056 bytes
TLOG_SAMPLE_SIZE = 0x44  # 68 bytes
TLOG_RING_CAPACITY = 1000
TLOG_FLUSH_THRESHOLD = 950  # > 949
TLOG_BATCH_SAMPLES = 900
TLOG_MAX_SAMPLES = 180000  # > 179,999 -> error 32 (1 hour @ 20 ms)
TLOG_DOUBLE_BUF_TOTAL = 0x21778  # 0x428 + 2 * 0x109a8

TIME_RECORD_SIZE = 0x20  # 32 bytes
TIME_MAX_TICKS_10MS = 3599999  # 9:59:59'99
TIME_VIEW_MAX_TAIL_RECORDS = 99
FILE_LIST_ENTRY_SIZE = 32
FILE_LIST_MAX_TIME = 255
FILE_LIST_MAX_TRV = 10
FILE_LIST_RAM_STRIDE = 0x1FE4  # 4 + 255 * 32

GPS_ARCSEC_SCALE = 1843200.0  # 0x1c2000 = 512 * 3600 (1/512 arcsec per unit)

PALETTE_NAMES = (
    "Meter Big",
    "Meter Small Left Top",
    "Meter Small Center Top",
    "Meter Small Right Top",
    "Meter Small Left Bottom",
    "Meter Small Center Bottom",
    "Meter Small Right Bottom",
)

TIME_BUTTON_LABELS = {
    1: "START ,",
    2: "STOP  ,",
    3: "MARKER,",
    9: "END   ,",
}


@dataclass(frozen=True)
class GpsDateTime:
    year: int
    month: int
    day: int
    hour: int
    minute: int
    second: int
    pad: int = 0

    def to_bytes(self) -> bytes:
        return struct.pack(
            "<hBBBBBB",
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
            self.pad,
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "GpsDateTime":
        if len(raw) != 8:
            raise ValueError(f"GpsDateTime requires 8 bytes, got {len(raw)}")
        y, mo, d, h, mi, s, pad = struct.unpack("<hBBBBBB", raw)
        return cls(y, mo, d, h, mi, s, pad)


@dataclass(frozen=True)
class MtrInfoRecord:
    active_scene: int
    custom_scenes: tuple[tuple[int, ...], ...]
    nismo_mode: int
    lap_log_sw: int

    def restore_effective(self) -> "MtrInfoRecord":
        """Reproduce 0x091e7040 restore normalization (scene % 11, LapLogSw gated by Nismo == 1)."""
        scene = self.active_scene % MFD_TOTAL_SCENE_COUNT
        lap = self.lap_log_sw if self.nismo_mode == 1 else 0
        return MtrInfoRecord(
            active_scene=scene,
            custom_scenes=self.custom_scenes,
            nismo_mode=self.nismo_mode,
            lap_log_sw=lap,
        )

    def sanitize_for_save(self) -> "MtrInfoRecord":
        """Reproduce 0x091e5a98(buf, 0x20): replace temporary Circuit mode (32) with empty (1)."""
        cleaned = tuple(
            tuple(1 if cid == 0x20 else cid for cid in scene)
            for scene in self.custom_scenes
        )
        return MtrInfoRecord(
            active_scene=self.active_scene,
            custom_scenes=cleaned,
            nismo_mode=self.nismo_mode,
            lap_log_sw=self.lap_log_sw,
        )


def parse_mtrinfo(blob: bytes) -> MtrInfoRecord:
    if len(blob) != MTRINFO_SIZE:
        raise ValueError(
            f"MTRINFO.dat must be exactly {MTRINFO_SIZE} bytes (0x09218e2c unlinks mismatched files), got {len(blob)}"
        )
    words = struct.unpack("<31I", blob)
    active_scene = words[0]
    custom_scenes = tuple(
        tuple(words[1 + s * MTRINFO_PALETTES_PER_SCENE : 1 + (s + 1) * MTRINFO_PALETTES_PER_SCENE])
        for s in range(MTRINFO_CUSTOM_SCENE_COUNT)
    )
    return MtrInfoRecord(
        active_scene=active_scene,
        custom_scenes=custom_scenes,
        nismo_mode=words[29],
        lap_log_sw=words[30],
    )


def build_mtrinfo(record: MtrInfoRecord, *, sanitize: bool = False) -> bytes:
    rec = record.sanitize_for_save() if sanitize else record
    if len(rec.custom_scenes) != MTRINFO_CUSTOM_SCENE_COUNT:
        raise ValueError(f"Expected {MTRINFO_CUSTOM_SCENE_COUNT} custom scenes, got {len(rec.custom_scenes)}")
    flat: list[int] = [rec.active_scene]
    for idx, scene in enumerate(rec.custom_scenes):
        if len(scene) != MTRINFO_PALETTES_PER_SCENE:
            raise ValueError(f"Custom scene {idx + 1} must have {MTRINFO_PALETTES_PER_SCENE} palettes")
        flat.extend(scene)
    flat.extend([rec.nismo_mode, rec.lap_log_sw])
    return struct.pack("<31I", *flat)


@dataclass(frozen=True)
class TimeRecord:
    record_flag: int
    gps_time_gmt: GpsDateTime
    gps_time_local: GpsDateTime
    button: int
    sect: int
    section_time: tuple[int, int, int, int]
    total_time: tuple[int, int, int, int]


def parse_time_records(blob: bytes) -> list[TimeRecord]:
    if len(blob) % TIME_RECORD_SIZE != 0:
        raise ValueError(
            f"TIME file size {len(blob)} is not a multiple of {TIME_RECORD_SIZE} bytes"
        )
    records: list[TimeRecord] = []
    for off in range(0, len(blob), TIME_RECORD_SIZE):
        chunk = blob[off : off + TIME_RECORD_SIZE]
        flag = struct.unpack_from("<I", chunk, 0x00)[0]
        gmt = GpsDateTime.from_bytes(chunk[0x04:0x0C])
        local = GpsDateTime.from_bytes(chunk[0x0C:0x14])
        button, sect = struct.unpack_from("<HH", chunk, 0x14)
        st = struct.unpack_from("<BBBB", chunk, 0x18)
        tt = struct.unpack_from("<BBBB", chunk, 0x1C)
        records.append(
            TimeRecord(
                record_flag=flag,
                gps_time_gmt=gmt,
                gps_time_local=local,
                button=button,
                sect=sect,
                section_time=st,
                total_time=tt,
            )
        )
    return records


def build_time_records(records: list[TimeRecord]) -> bytes:
    out = bytearray()
    for rec in records:
        out.extend(struct.pack("<I", rec.record_flag))
        out.extend(rec.gps_time_gmt.to_bytes())
        out.extend(rec.gps_time_local.to_bytes())
        out.extend(struct.pack("<HH", rec.button, rec.sect))
        out.extend(struct.pack("<BBBB", *rec.section_time))
        out.extend(struct.pack("<BBBB", *rec.total_time))
    return bytes(out)


def format_time_csv(records: list[TimeRecord], *, include_header: bool = True) -> bytes:
    """Reproduce 0x09219f68 byte-for-byte, including trailing newline padding to a 4-byte boundary."""
    buf = bytearray()
    if include_header:
        buf.extend(b"Date,Clock,Button,Sect,Section Time,Total Time \n")
    for rec in records:
        lt = rec.gps_time_local
        buf.extend(
            f"{lt.year:04d}/{lt.month:02d}/{lt.day:02d},{lt.hour:02d}:{lt.minute:02d}:{lt.second:02d},".encode(
                "ascii"
            )
        )
        btn = TIME_BUTTON_LABELS.get(rec.button, ",")
        buf.extend(btn.encode("ascii"))
        buf.extend(f"{rec.sect:04d},".encode("ascii"))
        sh, sm, ss, sc = rec.section_time
        th, tm, ts, tc = rec.total_time
        buf.extend(f"{sh:02d}:{sm:02d}:{ss:02d}'{sc:02d},".encode("ascii"))
        buf.extend(f"{th:02d}:{tm:02d}:{ts:02d}'{tc:02d}\n".encode("ascii"))
    rem = len(buf) % 4
    if rem != 0:
        buf.extend(b"\n" * (4 - rem))
    return bytes(buf)


@dataclass(frozen=True)
class TlogHeader:
    format_version: int
    reserved: int
    vcl_id: int
    start_time_local: GpsDateTime
    metadata_tail: bytes = b"\x00" * (TLOG_METADATA_SIZE - 12)


@dataclass(frozen=True)
class TlogSample:
    tick_10ms: int
    lap_time_mark: tuple[int, int, int, int]
    lap_separator: int
    eg_rpm_0: int
    open_accele_pedal_0: int
    rudder_strg_0: int
    eg_rpm_1: int
    open_accele_pedal_1: int
    rudder_strg_1: int
    eg_coolant_temp_20: int
    g_force_accele: int
    g_force_corner: int
    boost_press: int
    gear_pos: int
    bk_fluid_press: int
    vcl_speed_index: int
    eg_oil_temp: int
    tm_oil_temp: int
    eco_level: int
    reserved_zero: int
    gps_speed: float
    gps_direct: float
    gps_dimension: int
    gps_latitude_raw: int
    gps_longitude_raw: int
    gps_altitude_raw: int

    @property
    def gps_latitude_deg(self) -> float:
        return self.gps_latitude_raw / GPS_ARCSEC_SCALE

    @property
    def gps_longitude_deg(self) -> float:
        return self.gps_longitude_raw / GPS_ARCSEC_SCALE


_TLOG_SAMPLE_STRUCT = struct.Struct("<I4BHHHhHHhHHHHHHHHHhHffIiii")
assert _TLOG_SAMPLE_STRUCT.size == TLOG_SAMPLE_SIZE


def parse_tlog(blob: bytes) -> tuple[TlogHeader, list[TlogSample]]:
    if len(blob) < TLOG_PREFIX_SIZE:
        raise ValueError(f"TLOG file too short ({len(blob)} B < {TLOG_PREFIX_SIZE} B header+metadata)")
    body_len = len(blob) - TLOG_PREFIX_SIZE
    if body_len % TLOG_SAMPLE_SIZE != 0:
        raise ValueError(
            f"TLOG telemetry body length {body_len} is not a multiple of {TLOG_SAMPLE_SIZE} bytes"
        )
    fmt_ver, reserved = struct.unpack_from("<II", blob, 0x00)
    vcl_id, _pad = struct.unpack_from("<HH", blob, 0x08)
    start_time = GpsDateTime.from_bytes(blob[0x0C:0x14])
    meta_tail = blob[0x14:TLOG_PREFIX_SIZE]
    header = TlogHeader(
        format_version=fmt_ver,
        reserved=reserved,
        vcl_id=vcl_id,
        start_time_local=start_time,
        metadata_tail=meta_tail,
    )
    samples: list[TlogSample] = []
    for off in range(TLOG_PREFIX_SIZE, len(blob), TLOG_SAMPLE_SIZE):
        u = _TLOG_SAMPLE_STRUCT.unpack_from(blob, off)
        samples.append(
            TlogSample(
                tick_10ms=u[0],
                lap_time_mark=(u[1], u[2], u[3], u[4]),
                lap_separator=u[5],
                eg_rpm_0=u[6],
                open_accele_pedal_0=u[7],
                rudder_strg_0=u[8],
                eg_rpm_1=u[9],
                open_accele_pedal_1=u[10],
                rudder_strg_1=u[11],
                eg_coolant_temp_20=u[12],
                g_force_accele=u[13],
                g_force_corner=u[14],
                boost_press=u[15],
                gear_pos=u[16],
                bk_fluid_press=u[17],
                vcl_speed_index=u[18],
                eg_oil_temp=u[19],
                tm_oil_temp=u[20],
                eco_level=u[21],
                reserved_zero=u[22],
                gps_speed=u[23],
                gps_direct=u[24],
                gps_dimension=u[25],
                gps_latitude_raw=u[26],
                gps_longitude_raw=u[27],
                gps_altitude_raw=u[28],
            )
        )
    return header, samples


def build_tlog(header: TlogHeader, samples: list[TlogSample]) -> bytes:
    if len(header.metadata_tail) != TLOG_METADATA_SIZE - 12:
        raise ValueError(
            f"metadata_tail must be {TLOG_METADATA_SIZE - 12} bytes, got {len(header.metadata_tail)}"
        )
    out = bytearray()
    out.extend(struct.pack("<II", header.format_version, header.reserved))
    out.extend(struct.pack("<HH", header.vcl_id, 0))
    out.extend(header.start_time_local.to_bytes())
    out.extend(header.metadata_tail)
    assert len(out) == TLOG_PREFIX_SIZE
    for s in samples:
        out.extend(
            _TLOG_SAMPLE_STRUCT.pack(
                s.tick_10ms,
                *s.lap_time_mark,
                s.lap_separator,
                s.eg_rpm_0,
                s.open_accele_pedal_0,
                s.rudder_strg_0,
                s.eg_rpm_1,
                s.open_accele_pedal_1,
                s.rudder_strg_1,
                s.eg_coolant_temp_20,
                s.g_force_accele,
                s.g_force_corner,
                s.boost_press,
                s.gear_pos,
                s.bk_fluid_press,
                s.vcl_speed_index,
                s.eg_oil_temp,
                s.tm_oil_temp,
                s.eco_level,
                s.reserved_zero,
                s.gps_speed,
                s.gps_direct,
                s.gps_dimension,
                s.gps_latitude_raw,
                s.gps_longitude_raw,
                s.gps_altitude_raw,
            )
        )
    return bytes(out)


def parse_file_list(blob: bytes) -> list[str]:
    if len(blob) < 4:
        raise ValueError(f"File list too short ({len(blob)} B < 4 B)")
    count = struct.unpack_from("<I", blob, 0)[0]
    expected_min = 4 + count * FILE_LIST_ENTRY_SIZE
    if len(blob) < expected_min:
        raise ValueError(f"File list truncated: count={count} requires {expected_min} B, got {len(blob)} B")
    names: list[str] = []
    for idx in range(count):
        off = 4 + idx * FILE_LIST_ENTRY_SIZE
        raw = blob[off : off + FILE_LIST_ENTRY_SIZE]
        nul = raw.find(0)
        text = raw[:nul] if nul >= 0 else raw
        names.append(text.decode("ascii"))
    return names


def build_file_list(names: list[str], *, max_entries: int = FILE_LIST_MAX_TIME) -> bytes:
    if len(names) > max_entries:
        raise ValueError(f"Too many entries ({len(names)} > {max_entries})")
    out = bytearray(struct.pack("<I", len(names)))
    for name in names:
        raw = name.encode("ascii")
        if len(raw) >= FILE_LIST_ENTRY_SIZE:
            raise ValueError(f"Filename {name!r} exceeds {FILE_LIST_ENTRY_SIZE - 1} ASCII bytes")
        out.extend(raw + b"\x00" * (FILE_LIST_ENTRY_SIZE - len(raw)))
    return bytes(out)


def _u16(data: bytes, am: AddressMap, va: int) -> int:
    off = am.address_to_offset(va)
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, am: AddressMap, va: int) -> int:
    return read_u32(data, am.address_to_offset(va))


def _cstr(data: bytes, am: AddressMap, va: int) -> str | None:
    if va == 0:
        return None
    off = am.address_to_offset(va)
    end = data.index(0, off)
    return data[off:end].decode("ascii")


def _region_digest(data: bytes, am: AddressMap, va: int, size: int) -> dict[str, Any]:
    off = am.address_to_offset(va)
    chunk = data[off : off + size]
    return {
        "va": f"0x{va:08x}",
        "file_offset": f"0x{off:08x}",
        "size_bytes": size,
        "sha256": hashlib.sha256(chunk).hexdigest(),
    }


def build_evidence(app_path: Path = DEFAULT_APP_PATH) -> dict[str, Any]:
    resolved = app_path if app_path.is_absolute() else (ROOT / app_path)
    data = resolved.read_bytes()
    app_sha256 = hashlib.sha256(data).hexdigest()
    if app_sha256 != EXPECTED_APP_SHA256:
        raise ValueError(f"APP.BIN SHA-256 mismatch: {app_sha256} != {EXPECTED_APP_SHA256}")
    am = AddressMap(APP_RUNTIME_BASE, len(data))

    # 1. Verify 16 HDLMFD_File descriptors at 0x09f0cd24 (stride 0x24)
    descriptors = []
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
    assert 0x0C9E8A54 - 0x0C9E6A70 == FILE_LIST_RAM_STRIDE
    assert 0x0C9EAA38 - 0x0C9E8A54 == FILE_LIST_RAM_STRIDE

    # 2. Verify 11-scene x 7-palette default table at 0x0a170880 (11 * 32 = 352 B)
    default_scenes = []
    for row in range(MFD_TOTAL_SCENE_COUNT):
        base = 0x0A170880 + row * 0x20
        words = [_u32(data, am, base + k * 4) for k in range(8)]
        scene_id = words[0]
        palettes = words[1:]
        default_scenes.append(
            {
                "table_row": row,
                "va": f"0x{base:08x}",
                "scene_id": scene_id,
                "persisted_in_mtrinfo": 1 <= scene_id <= MTRINFO_CUSTOM_SCENE_COUNT,
                "palettes": palettes,
            }
        )
    assert sorted(s["scene_id"] for s in default_scenes) == list(range(1, MFD_TOTAL_SCENE_COUNT + 1))

    # 3. Verify MTRINFO.dat literals (0x091e5730, 0x091e5904, 0x091e5a98, 0x091e7040)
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

    # 4. Verify 33-entry polling divider table at 0x0a170b6c (33 * 8 = 264 B)
    polling_dividers = []
    for idx in range(MFD_TOTAL_CONTENT_COUNT):
        base = 0x0A170B6C + idx * 8
        cid = _u32(data, am, base)
        div = _u32(data, am, base + 4)
        assert cid == idx
        polling_dividers.append({"internal_content_id": cid, "divider": div})

    # 5. Verify TLOG literals and limits (0x0921078c, 0x09210a1c, 0x09210dcc, 0x09210f58, 0x09211344, 0x09212ab8)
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

    # 6. Verify TIME literals & CSV templates (0x09210504, 0x09219f68)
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
    assert csv_labels == {"1": "START ,", "2": "STOP  ,", "3": "MARKER,", "9": "END   ,", "default": ","}

    # 7. Verify CLEAR_ALL root paths removed by 0x11da (0x09218344)
    assert _cstr(data, am, 0x09F0D3EC) == "/USER/MFD"
    assert _cstr(data, am, 0x09F0D4F0) == "/MFD"

    tlog_sample_fields = [
        {"offset": "0x00", "size": 4, "type": "u32", "name": "tick_10ms", "source": "0x09370340 (10 ms tick, cached at 0x0ec45cb4 + 0xf80)"},
        {"offset": "0x04", "size": 4, "type": "u8[4]", "name": "lap_time_mark", "source": "0x0ec45cb4 + 0xf78 (section_time HH,MM,SS,CC; filled by 0x09210f58 on separator)"},
        {"offset": "0x08", "size": 2, "type": "u16", "name": "lap_separator", "source": "0 normal sample; 1=START, 2=STOP, 3=MARKER, 9=END via 0x09210f58"},
        {"offset": "0x0a", "size": 2, "type": "u16", "name": "eg_rpm_0", "source": "0x0ec45cb4 + 0x06 (0x180 EngineRPM sample 0)"},
        {"offset": "0x0c", "size": 2, "type": "u16", "name": "open_accele_pedal_0", "source": "0x0ec45cb4 + 0x02 (0x180 RawSensor sample 0)"},
        {"offset": "0x0e", "size": 2, "type": "s16", "name": "rudder_strg_0", "source": "0x0ec45cb4 + 0x0e (0x002 SteeringAngle sample 0)"},
        {"offset": "0x10", "size": 2, "type": "u16", "name": "eg_rpm_1", "source": "0x0ec45cb4 + 0x08 (0x180 EngineRPM sample 1)"},
        {"offset": "0x12", "size": 2, "type": "u16", "name": "open_accele_pedal_1", "source": "0x0ec45cb4 + 0x04 (0x180 RawSensor sample 1)"},
        {"offset": "0x14", "size": 2, "type": "s16", "name": "rudder_strg_1", "source": "0x0ec45cb4 + 0x10 (0x002 SteeringAngle sample 1)"},
        {"offset": "0x16", "size": 2, "type": "u16", "name": "eg_coolant_temp_20", "source": "0x0ec45cb4 + 0x16 (0x2d5 EngineCoolantTemp)"},
        {"offset": "0x18", "size": 2, "type": "u16", "name": "g_force_accele", "source": "0x0ec45cb4 + 0x34 (0x292 LONG_ACC_02)"},
        {"offset": "0x1a", "size": 2, "type": "u16", "name": "g_force_corner", "source": "0x0ec45cb4 + 0x36 (0x292 TRANS_ACC_02)"},
        {"offset": "0x1c", "size": 2, "type": "u16", "name": "boost_press", "source": "0x0ec45cb4 + 0x26 (0x2d5 BOOST_pressure)"},
        {"offset": "0x1e", "size": 2, "type": "u16", "name": "gear_pos", "source": "0x0ec45cb4 + 0x28 (0x2d5 ATCVT_RangeIndication)"},
        {"offset": "0x20", "size": 2, "type": "u16", "name": "bk_fluid_press", "source": "0x0ec45cb4 + 0x22 (0x292 PSS_02)"},
        {"offset": "0x22", "size": 2, "type": "u16", "name": "vcl_speed_index", "source": "0x0ec45cb4 + 0x2e (0x59a Display_Speed)"},
        {"offset": "0x24", "size": 2, "type": "u16", "name": "eg_oil_temp", "source": "0x0ec45cb4 + 0x1a (0x59a ENG_OIL_TEMP)"},
        {"offset": "0x26", "size": 2, "type": "u16", "name": "tm_oil_temp", "source": "0x0ec45cb4 + 0x1e (0x59a Trans_oil_Temp)"},
        {"offset": "0x28", "size": 2, "type": "s16", "name": "eco_level", "source": "0x0ec45cb4 + 0x64 (eco_level)"},
        {"offset": "0x2a", "size": 2, "type": "u16", "name": "reserved_zero", "source": "constant 0"},
        {"offset": "0x2c", "size": 4, "type": "f32", "name": "gps_speed", "source": "0x0ec45cb4 + 0x88 (GPSInfo + 0x18)"},
        {"offset": "0x30", "size": 4, "type": "f32", "name": "gps_direct", "source": "0x0ec45cb4 + 0x8c (GPSInfo + 0x1c)"},
        {"offset": "0x34", "size": 4, "type": "u32", "name": "gps_dimension", "source": "0x0ec45cb4 + 0x84 (GPSInfo + 0x14)"},
        {"offset": "0x38", "size": 4, "type": "s32", "name": "gps_latitude_raw", "source": "0x0ec45cb4 + 0x90 (GPSInfo + 0x20, 1/512 arcsec = deg * 1,843,200)"},
        {"offset": "0x3c", "size": 4, "type": "s32", "name": "gps_longitude_raw", "source": "0x0ec45cb4 + 0x94 (GPSInfo + 0x24, 1/512 arcsec = deg * 1,843,200)"},
        {"offset": "0x40", "size": 4, "type": "s32", "name": "gps_altitude_raw", "source": "0x0ec45cb4 + 0x98 (GPSInfo + 0x28)"},
    ]
    assert sum(f["size"] for f in tlog_sample_fields) == TLOG_SAMPLE_SIZE

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "image_id": "x2j-app-x2j92044",
            "app_path": str(DEFAULT_APP_PATH),
            "size_bytes": len(data),
            "sha256": app_sha256,
        },
        "verified_regions": {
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
        },
        "file_descriptors": descriptors,
        "mtrinfo_contract": {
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
                {"offset": "0x04", "size": 28, "type": "u32[7]", "name": "custom_scene_1_palettes"},
                {"offset": "0x20", "size": 28, "type": "u32[7]", "name": "custom_scene_2_palettes"},
                {"offset": "0x3c", "size": 28, "type": "u32[7]", "name": "custom_scene_3_palettes"},
                {"offset": "0x58", "size": 28, "type": "u32[7]", "name": "custom_scene_4_palettes"},
                {"offset": "0x74", "size": 4, "type": "u32", "name": "nismo_mode"},
                {"offset": "0x78", "size": 4, "type": "u32", "name": "lap_log_sw"},
            ],
        },
        "tlog_contract": {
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
                {"offset": "0x000", "size": 4, "type": "u32", "name": "format_version", "source": "constant 1 written by 0x09210dcc at 0x0ec46dc0 + 0x08"},
                {"offset": "0x004", "size": 4, "type": "u32", "name": "reserved", "source": "zeroed by 0x0921078c"},
                {"offset": "0x008", "size": 2, "type": "u16", "name": "vcl_id", "source": "*(u16*)0x0ec45cb4 copied by 0x09210dcc"},
                {"offset": "0x00a", "size": 2, "type": "u16", "name": "pad", "source": "0"},
                {"offset": "0x00c", "size": 8, "type": "GpsDateTime", "name": "start_time_local", "source": "0x0ec45cb4 + 0x70 copied by 0x09210dcc"},
                {"offset": "0x014", "size": 128, "type": "u8[128]", "name": "cleared_block", "source": "bzero(..., 0x80) in 0x09210dcc"},
                {"offset": "0x094", "size": 908, "type": "u8[908]", "name": "metadata_tail", "source": "zeroed by bzero(0x0ec46dc0, 0x21778)"},
            ],
            "sample_fields": tlog_sample_fields,
        },
        "time_and_list_contract": {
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
                {"offset": "0x00", "size": 4, "type": "u32", "name": "record_flag", "source": "constant 1 in 0x09210920"},
                {"offset": "0x04", "size": 8, "type": "GpsDateTime", "name": "gps_time_gmt", "source": "0x0ec45cb4 + 0x78 (read by 0x09219428)"},
                {"offset": "0x0c", "size": 8, "type": "GpsDateTime", "name": "gps_time_local", "source": "0x0ec45cb4 + 0x70"},
                {"offset": "0x14", "size": 2, "type": "u16", "name": "button", "source": "0x0ec45cb4 + 0xf76 (1=START, 2=STOP, 3=MARKER, 9=END)"},
                {"offset": "0x16", "size": 2, "type": "u16", "name": "sect", "source": "0x0ec45cb4 + 0xf74"},
                {"offset": "0x18", "size": 4, "type": "u8[4]", "name": "section_time", "source": "0x0ec45cb4 + 0xf78 (HH, MM, SS, CC)"},
                {"offset": "0x1c", "size": 4, "type": "u8[4]", "name": "total_time", "source": "0x0ec45cb4 + 0xf7c (HH, MM, SS, CC, cap 9:59:59'99)"},
            ],
            "directory_lists": {
                "format": "u32 count + count * char[32] NUL-terminated ASCII filenames",
                "ram_stride_bytes": FILE_LIST_RAM_STRIDE,
                "timelist": {"path": "/USER/MFD/CTL/TIMELIST.dat", "ram_va": "0x0c9e6a70", "max_entries": FILE_LIST_MAX_TIME},
                "trv1list": {"path": "/USER/MFD/CTL/TRV1LIST.dat", "ram_va": "0x0c9e8a54", "max_entries": FILE_LIST_MAX_TRV},
                "trv2list": {"path": "/USER/MFD/CTL/TRV2LIST.dat", "ram_va": "0x0c9eaa38", "max_entries": FILE_LIST_MAX_TRV},
            },
        },
        "extensibility_and_runtime_config_bounds": {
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
                "safe_usb_paths": ["/x/MFD1", "/x/MFDM", "/x/V36MFD/mfd-parameters.app.bin"],
                "integrity_and_fallback": "Magic + exact size + CRC-32 + APP.BIN SHA-256 binding; fail-closed fallback leaves Input Value mode = 0 (native V-CAN).",
            },
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify X2J92044 MFD storage formats (MTRINFO.dat, TIME, TLOG) and extensibility bounds."
    )
    parser.add_argument("--app", type=Path, default=DEFAULT_APP_PATH)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--check", type=Path, default=None)
    args = parser.parse_args(argv)

    evidence = build_evidence(args.app)
    rendered = json.dumps(evidence, indent=2, ensure_ascii=False) + "\n"

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check is not None:
        expected = args.check.read_text(encoding="utf-8")
        if rendered != expected:
            print(f"Mismatch against {args.check}", file=sys.stderr)
            return 1

    if args.output is None and args.check is None:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

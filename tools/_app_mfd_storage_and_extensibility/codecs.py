"""Binary codecs for MTRINFO.dat, TIME*.dat, TLOG*.dat, and directory list files."""

from __future__ import annotations

from dataclasses import dataclass
import struct

from tools._app_mfd_storage_and_extensibility.constants import (
    FILE_LIST_ENTRY_SIZE,
    FILE_LIST_MAX_TIME,
    GPS_ARCSEC_SCALE,
    MFD_TOTAL_SCENE_COUNT,
    MTRINFO_CUSTOM_SCENE_COUNT,
    MTRINFO_PALETTES_PER_SCENE,
    MTRINFO_SIZE,
    TIME_BUTTON_LABELS,
    TIME_RECORD_SIZE,
    TLOG_METADATA_SIZE,
    TLOG_PREFIX_SIZE,
    TLOG_SAMPLE_SIZE,
)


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
    def from_bytes(cls, raw: bytes) -> GpsDateTime:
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

    def restore_effective(self) -> MtrInfoRecord:
        """Reproduce 0x091e7040 restore normalization (scene % 11, LapLogSw gated by Nismo == 1)."""
        scene = self.active_scene % MFD_TOTAL_SCENE_COUNT
        lap = self.lap_log_sw if self.nismo_mode == 1 else 0
        return MtrInfoRecord(
            active_scene=scene,
            custom_scenes=self.custom_scenes,
            nismo_mode=self.nismo_mode,
            lap_log_sw=lap,
        )

    def sanitize_for_save(self) -> MtrInfoRecord:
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
            f"MTRINFO.dat must be exactly {MTRINFO_SIZE} bytes "
            f"(0x09218e2c unlinks mismatched files), got {len(blob)}"
        )
    words = struct.unpack("<31I", blob)
    active_scene = words[0]
    custom_scenes = tuple(
        tuple(
            words[
                1 + s * MTRINFO_PALETTES_PER_SCENE : 1
                + (s + 1) * MTRINFO_PALETTES_PER_SCENE
            ]
        )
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
        raise ValueError(
            f"Expected {MTRINFO_CUSTOM_SCENE_COUNT} custom scenes, got {len(rec.custom_scenes)}"
        )
    flat: list[int] = [rec.active_scene]
    for idx, scene in enumerate(rec.custom_scenes):
        if len(scene) != MTRINFO_PALETTES_PER_SCENE:
            raise ValueError(
                f"Custom scene {idx + 1} must have {MTRINFO_PALETTES_PER_SCENE} palettes"
            )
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
        st_b0, st_b1, st_b2, st_b3 = struct.unpack_from("<BBBB", chunk, 0x18)
        tt_b0, tt_b1, tt_b2, tt_b3 = struct.unpack_from("<BBBB", chunk, 0x1C)
        records.append(
            TimeRecord(
                record_flag=flag,
                gps_time_gmt=gmt,
                gps_time_local=local,
                button=button,
                sect=sect,
                section_time=(st_b0, st_b1, st_b2, st_b3),
                total_time=(tt_b0, tt_b1, tt_b2, tt_b3),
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
        raise ValueError(
            f"TLOG file too short ({len(blob)} B < {TLOG_PREFIX_SIZE} B header+metadata)"
        )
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
        raise ValueError(
            f"File list truncated: count={count} requires {expected_min} B, got {len(blob)} B"
        )
    names: list[str] = []
    for idx in range(count):
        off = 4 + idx * FILE_LIST_ENTRY_SIZE
        raw = blob[off : off + FILE_LIST_ENTRY_SIZE]
        nul = raw.find(0)
        text = raw[:nul] if nul >= 0 else raw
        names.append(text.decode("ascii"))
    return names


def build_file_list(
    names: list[str], *, max_entries: int = FILE_LIST_MAX_TIME
) -> bytes:
    if len(names) > max_entries:
        raise ValueError(f"Too many entries ({len(names)} > {max_entries})")
    out = bytearray(struct.pack("<I", len(names)))
    for name in names:
        raw = name.encode("ascii")
        if len(raw) >= FILE_LIST_ENTRY_SIZE:
            raise ValueError(
                f"Filename {name!r} exceeds {FILE_LIST_ENTRY_SIZE - 1} ASCII bytes"
            )
        out.extend(raw + b"\x00" * (FILE_LIST_ENTRY_SIZE - len(raw)))
    return bytes(out)

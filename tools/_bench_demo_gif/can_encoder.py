"""Exact CAN frame encoder matching configs/signals-catalog.toml and ECU_CTRL."""

from __future__ import annotations

from dataclasses import dataclass
import struct

SCHEMA_CRC16 = 0x94E7
TEL_STATUS_STREAM = 0x01
TEL_STATUS_AUTOSTART = 0x10
TEL_STATUS_ROT_IDLE = 0x40


@dataclass(frozen=True)
class TelemetrySample:
    """Physical vehicle and JK08A v3 telemetry values for one schedule tick."""

    rpm: float = 2400.0
    speed_kmh: float = 80.0
    gear: int = 3  # 1..6 -> M1..M6, 0 -> N
    throttle_pct: float = 24.0
    brake_pct: float = 0.0
    water_temp_c: float = 89.0
    oil_temp_c: float = 98.0
    iat_c: float = 34.0
    battery_v: float = 14.1
    engine_load_pct: float = 48.0
    ign_timing_deg: float = 28.0
    apc_timing_deg: float = 30.0
    knock_timing_deg: float = 0.0
    bfs_ms: float = 4.2
    maf_gs: float = 55.0
    knock_count: int = 0
    inj_pw_b1_ms: float = 4.2
    inj_pw_b2_ms: float = 4.3
    afr_b1: float = 14.6
    afr_b2: float = 14.7
    stft_b1_pct: float = -1.2
    stft_b2_pct: float = -1.0
    ltft_b1_pct: float = 2.1
    ltft_b2_pct: float = 2.3
    cvtc_in_deg: float = 12.0
    cvtc_ex_deg: float = -4.0
    lat_g: float = 0.0
    yaw_dps: float = 0.0
    active_map: int = 1  # 1..5
    launch_phase: int = 0  # 0=IDLE, 1=ACTIVE, 2=COOLDOWN
    rot_idle_active: bool = False
    autostart_enabled: bool = True
    ecu_online: bool = True


def _clamp_u8(val: float) -> int:
    return max(0, min(255, round(val)))


def _clamp_s8(val: float) -> int:
    return max(-128, min(127, round(val)))


def _clamp_u16(val: float) -> int:
    return max(0, min(65535, round(val)))


def _clamp_s16(val: float) -> int:
    return max(-32768, min(32767, round(val)))


def _encode_nissan_frames(sample: TelemetrySample) -> list[tuple[int, bytes]]:
    # 0x174: TCM actual gear (low nibble of B3)
    g = max(0, min(6, sample.gear))
    b174_3 = ((g << 4) | g) if g > 0 else 0xAA
    f_174 = bytes([0xFF, 0xE7, 0x1C, b174_3, 0x0B, 0x80, 0x00, 0x00])

    # 0x421: PRND / Manual selector (B0 >> 3: 3=N, 16..21=M1..M6)
    prnd_code = (15 + g) if g > 0 else 3
    f_421 = bytes([(prnd_code & 0x1F) << 3, 0x00])

    # 0x180: RPM (B0..1 BE * 0.125), Accel pedal (B5 * 100/255)
    rpm_raw = _clamp_u16(sample.rpm / 0.125)
    pedal_raw = _clamp_u8(sample.throttle_pct * 255.0 / 100.0)
    f_180 = struct.pack(">HBBBBB", rpm_raw, 0, 0, 0, 0, pedal_raw) + b"\x00"

    # 0x280: Vehicle speed (B4..5 BE * 0.01 km/h)
    spd_raw = _clamp_u16(sample.speed_kmh * 100.0)
    f_280 = struct.pack(">II", 0, (spd_raw << 16))

    # 0x2A0: Lat G (B1..2 BE: offset 131.072, scale -0.004), Yaw (B3..4 BE: 8192, -0.25)
    lat_raw = _clamp_u16((131.072 - sample.lat_g) / 0.004)
    yaw_raw = _clamp_u16((8192.0 - sample.yaw_dps) / 0.25)
    f_2a0 = struct.pack(">BHHBBB", 0, lat_raw, yaw_raw, 0, 0, 0)

    # 0x2B4: Brake pressure (B0..1 BE * 0.02 %)
    brk_raw = _clamp_u16(sample.brake_pct / 0.02)
    f_2b4 = struct.pack(">H", brk_raw) + b"\x00" * 6

    # 0x551: Coolant temp (B0 + (-40 C)); clamp into valid -39..200 C (raw 1..240)
    clt_raw = max(1, min(240, round(sample.water_temp_c + 40.0)))
    f_551 = bytes([clt_raw, 0, 0, 0, 0, 0, 0, 0])

    return [
        (0x174, f_174),
        (0x180, f_180),
        (0x280, f_280),
        (0x2A0, f_2a0),
        (0x2B4, f_2b4),
        (0x421, f_421),
        (0x551, f_551),
    ]


def _encode_jk08a_frames(sample: TelemetrySample) -> list[tuple[int, bytes]]:
    f_6f0 = struct.pack(
        ">BHBBbh",
        0,
        _clamp_u16(sample.bfs_ms * 2048.0),
        _clamp_u8(sample.engine_load_pct / 0.78125),
        _clamp_u8(110.0 - sample.apc_timing_deg),
        _clamp_s8(sample.ign_timing_deg),
        _clamp_s16(sample.knock_timing_deg * 256.0),
    )
    f_6f1 = struct.pack(
        ">HHBBBB",
        _clamp_u16(sample.maf_gs * 100.0),
        _clamp_u16(sample.throttle_pct / 0.030773387235753676),
        _clamp_u8(sample.throttle_pct * 255.0 / 100.0),
        0,
        _clamp_u8(sample.knock_count),
        0,
    )
    f_6f2 = struct.pack(
        ">HHBBBB",
        _clamp_u16(sample.inj_pw_b1_ms * 100.0),
        _clamp_u16(sample.inj_pw_b2_ms * 100.0),
        0,
        0,
        0,
        sample.launch_phase & 0xF,
    )
    f_6f3 = struct.pack(
        ">HHHBB",
        _clamp_u16(sample.afr_b1 / 0.002),
        _clamp_u16(sample.afr_b2 / 0.002),
        16384,
        0,
        max(0, min(4, sample.active_map - 1)),
    )
    cv_in = _clamp_u8((sample.cvtc_in_deg + 64.0) * 2.0)
    cv_ex = _clamp_u8((sample.cvtc_ex_deg + 64.0) * 2.0)
    f_6f5 = bytes([cv_in, cv_in, cv_in, 0, 0, cv_ex, cv_ex, cv_ex])
    maf_v_raw = _clamp_u16((1.1 + min(3.8, sample.maf_gs * 0.012)) / 0.005)
    f_6f6 = struct.pack(
        ">HHhh",
        maf_v_raw,
        maf_v_raw,
        _clamp_s16((sample.stft_b1_pct + 100.0) * 256.0),
        _clamp_s16((sample.stft_b2_pct + 100.0) * 256.0),
    )
    f_6f7 = struct.pack(
        ">BBBBhh",
        _clamp_u8(sample.iat_c + 50.0),
        _clamp_u8(sample.oil_temp_c + 50.0),
        _clamp_u8(sample.battery_v / 0.08),
        0,
        _clamp_s16((sample.ltft_b1_pct + 100.0) * 256.0),
        _clamp_s16((sample.ltft_b2_pct + 100.0) * 256.0),
    )
    frames: list[tuple[int, bytes]] = [
        (0x6F0, f_6f0),
        (0x6F1, f_6f1),
        (0x6F2, f_6f2),
        (0x6F3, f_6f3),
        (0x6F5, f_6f5),
        (0x6F6, f_6f6),
        (0x6F7, f_6f7),
    ]
    if sample.ecu_online:
        tel_status = TEL_STATUS_STREAM
        if sample.autostart_enabled:
            tel_status |= TEL_STATUS_AUTOSTART
        if sample.rot_idle_active:
            tel_status |= TEL_STATUS_ROT_IDLE
        f_6f8 = struct.pack(">BHBBBBB", 3, SCHEMA_CRC16, tel_status, 0, 0, 0, 0)
        frames.append((0x6F8, f_6f8))
    return frames


def encode_telemetry_frames(sample: TelemetrySample) -> list[tuple[int, bytes]]:
    """Encode a TelemetrySample into CAN (can_id, payload) pairs for MFS1."""
    return _encode_nissan_frames(sample) + _encode_jk08a_frames(sample)

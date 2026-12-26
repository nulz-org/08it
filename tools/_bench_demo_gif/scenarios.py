"""Declarative 6-scene demo layout and deterministic 20 Hz CAN trajectories."""

from __future__ import annotations

from dataclasses import dataclass
import math
import struct

from tools._bench_demo_gif.can_encoder import TelemetrySample, encode_telemetry_frames

BANK_STORE_SIZE = 640
PAGE_COUNT = 11
SLOTS_PER_PAGE = 7
TITLE_STRIDE = 20

# Tab X centers along the top MFD header bar (bottom-up Y = 448)
HEADER_TAB_X: tuple[int, ...] = tuple(43 + 50 * i for i in range(PAGE_COUNT))
HEADER_TAB_Y_BU = 448


@dataclass(frozen=True)
class DemoPageSpec:
    """One page inside the temporary 640-byte Bank 2 showcase layout."""

    page_index: int  # 0..10 (0='1', 1='2', 2='3', 3='4', 4='A', 5='B', ...)
    layout_kind: int  # 0=big_2small, 1=6small
    title: str
    pal: tuple[int, int, int, int, int, int, int]
    slot_view: tuple[int, int, int, int, int, int, int]


@dataclass(frozen=True)
class DemoSceneSpec:
    """Capture recipe for one showcase screen."""

    name: str
    page_index: int
    frame_count: int
    warmup_seconds: float
    duration_seconds: float
    loop_mode: bool = True
    reset_peaks: bool = False
    reset_accel: bool = False
    enable_accel: bool = False
    sample_hz: int = 20


DEMO_PAGES: tuple[DemoPageSpec, ...] = (
    # Page 0 ('1'): STREET — Big AFR AVG dial + Small OIL TEMP + IGN TIMING dials
    DemoPageSpec(
        page_index=0,
        layout_kind=0,
        title="STREET",
        pal=(45, 0, 0, 3, 0, 0, 7),
        slot_view=(1, 0, 0, 1, 0, 0, 1),
    ),
    # Page 1 ('2'): TRACK — Big 20s AFR AVG graph + Small OIL TEMP numeric + THROTTLE bar
    DemoPageSpec(
        page_index=1,
        layout_kind=0,
        title="TRACK",
        pal=(45, 0, 0, 3, 0, 0, 36),
        slot_view=(4, 0, 0, 2, 0, 0, 3),
    ),
    # Page 2 ('3'): FUEL & TUNING — 6small (AFR B1/B2, MAF dials, STFT/LTFT numeric, INJ PW bar)
    DemoPageSpec(
        page_index=2,
        layout_kind=1,
        title="FUEL & TUNING",
        pal=(0, 5, 34, 35, 47, 48, 49),
        slot_view=(0, 1, 1, 1, 2, 2, 3),
    ),
    # Page 3 ('4'): MONITOR — 14-channel live tables (Table 1 Big + Table 2 & 3 Small)
    DemoPageSpec(
        page_index=3,
        layout_kind=0,
        title="MONITOR",
        pal=(60, 0, 0, 61, 0, 0, 62),
        slot_view=(5, 0, 0, 5, 0, 0, 5),
    ),
    # Page 4 ('A'): ECU CONTROL — 4 ECU_CTRL widgets + Table 1 & Table 2
    DemoPageSpec(
        page_index=4,
        layout_kind=1,
        title="ECU CONTROL",
        pal=(0, 56, 57, 58, 60, 59, 61),
        slot_view=(0, 5, 5, 5, 5, 5, 5),
    ),
    # Page 5 ('B'): ACCEL TIMER — Big Accel Timer (cid 25) + Small SPEED (8) + GEAR (20)
    DemoPageSpec(
        page_index=5,
        layout_kind=0,
        title="ACCEL TIMER",
        pal=(25, 0, 0, 8, 0, 0, 20),
        slot_view=(5, 0, 0, 5, 0, 0, 5),
    ),
)

# Declarative 4 x 6 MFD_MON table rows (MON_STATE + 0x50, 24 bytes):
#   Table 1: WATER TEMP(2), OIL TEMP(3), AFR AVG(45), IGN TIMING(7), KNOCK CNT(41), BATTERY(44)
#   Table 2: AFR B1(5), AFR B2(34), STFT AVG(47), LTFT AVG(48), INJ PW(49), MAF FLOW(35)
#   Table 3: SPEED(8), THROTTLE(36), ENG LOAD(4), INTAKE AIR(6), CVTC IN(42), BRAKE(22)
#   Table 4: WATER TEMP(2), OIL TEMP(3), AFR B1(5), AFR B2(34), KNOCK CNT(41), BATTERY(44)
DEMO_TABLES_BYTES: bytes = bytes(
    [
        2,
        3,
        45,
        7,
        41,
        44,
        5,
        34,
        47,
        48,
        49,
        35,
        8,
        36,
        4,
        6,
        42,
        22,
        2,
        3,
        5,
        34,
        41,
        44,
    ]
)

DEMO_SCENES: tuple[DemoSceneSpec, ...] = (
    DemoSceneSpec(
        name="street",
        page_index=0,
        frame_count=20,
        warmup_seconds=1.5,
        duration_seconds=38.0,
        loop_mode=True,
        reset_peaks=True,
    ),
    DemoSceneSpec(
        name="track",
        page_index=1,
        frame_count=20,
        warmup_seconds=20.5,
        duration_seconds=36.0,
        loop_mode=True,
        reset_peaks=True,
    ),
    DemoSceneSpec(
        name="fuel_tuning",
        page_index=2,
        frame_count=18,
        warmup_seconds=1.5,
        duration_seconds=34.0,
        loop_mode=True,
        reset_peaks=True,
    ),
    DemoSceneSpec(
        name="monitor",
        page_index=3,
        frame_count=20,
        warmup_seconds=1.5,
        duration_seconds=38.0,
        loop_mode=True,
    ),
    DemoSceneSpec(
        name="ecu_control",
        page_index=4,
        frame_count=20,
        warmup_seconds=1.0,
        duration_seconds=38.0,
        loop_mode=True,
    ),
    DemoSceneSpec(
        name="accel_timer",
        page_index=5,
        frame_count=18,
        warmup_seconds=0.2,
        duration_seconds=32.0,
        loop_mode=False,
        reset_accel=True,
        enable_accel=True,
    ),
)

SCENE_BY_NAME: dict[str, DemoSceneSpec] = {s.name: s for s in DEMO_SCENES}


def build_demo_bank_store_bytes(
    pages: tuple[DemoPageSpec, ...] = DEMO_PAGES,
) -> bytes:
    """Serialize 640-byte MFD_UI bank_store[1] layout matching patches/app-mfd-ui.s."""
    # Default: 11 blank 6-gauge grids (matches ui_seed_blank_bank)
    pals: list[int] = []
    for _ in range(PAGE_COUNT):
        pals.extend((0, 1, 1, 1, 1, 1, 1))
    svs = [0] * (PAGE_COUNT * SLOTS_PER_PAGE)
    lks = [1] * PAGE_COUNT
    titles = [b"\x00" * TITLE_STRIDE for _ in range(PAGE_COUNT)]

    for spec in pages:
        if not 0 <= spec.page_index < PAGE_COUNT:
            raise ValueError(f"Invalid page_index: {spec.page_index}")
        base = spec.page_index * SLOTS_PER_PAGE
        pals[base : base + SLOTS_PER_PAGE] = list(spec.pal)
        svs[base : base + SLOTS_PER_PAGE] = list(spec.slot_view)
        lks[spec.page_index] = spec.layout_kind
        raw_title = spec.title.encode("ascii")[: TITLE_STRIDE - 1]
        titles[spec.page_index] = raw_title.ljust(TITLE_STRIDE, b"\x00")

    out = bytearray(BANK_STORE_SIZE)
    struct.pack_into(f"<{PAGE_COUNT * SLOTS_PER_PAGE}I", out, 0, *pals)
    out[308:385] = bytes(svs)
    out[385:396] = bytes(lks)
    for idx, title_bytes in enumerate(titles):
        start = 396 + idx * TITLE_STRIDE
        out[start : start + TITLE_STRIDE] = title_bytes
    return bytes(out)


def _smoothstep(x: float) -> float:
    clamped = max(0.0, min(1.0, x))
    return clamped * clamped * (3.0 - 2.0 * clamped)


def _sample_street(t: float) -> TelemetrySample:
    # Cruise (0..7s) -> sustained WOT pull (7..23s: AFR <= 10.8 > 5s triggers footer carousel +
    # red AFR sector + red OIL TEMP >= 125 C) -> cooldown (23..38s) with Peak ticks held.
    rise = _smoothstep((t - 5.0) / 4.5)
    fall = 1.0 - _smoothstep((t - 22.0) / 6.0)
    pull = rise * fall
    heat = _smoothstep((t - 7.0) / 6.0) * (1.0 - 0.65 * _smoothstep((t - 24.0) / 8.0))
    ripple = 0.10 * math.sin(t * 1.9)
    afr_base = 14.7 - 3.95 * pull + ripple
    oil = 96.0 + 31.0 * heat
    ign = 32.0 - 20.5 * pull + 1.2 * math.cos(t * 1.4)
    thr = 16.0 + 84.0 * pull
    return TelemetrySample(
        rpm=2200.0 + 4900.0 * pull,
        speed_kmh=68.0 + 95.0 * pull,
        gear=3 if pull < 0.6 else 4,
        throttle_pct=thr,
        water_temp_c=89.0 + 5.0 * heat,
        oil_temp_c=oil,
        iat_c=32.0 + 9.0 * heat,
        engine_load_pct=38.0 + 74.0 * pull,
        ign_timing_deg=ign,
        maf_gs=34.0 + 240.0 * pull,
        inj_pw_b1_ms=3.1 + 12.2 * pull,
        inj_pw_b2_ms=3.2 + 12.3 * pull,
        afr_b1=afr_base + 0.05,
        afr_b2=afr_base - 0.08,
        stft_b1_pct=-1.0 - 6.2 * pull,
        stft_b2_pct=-0.8 - 6.5 * pull,
        ltft_b1_pct=2.4 + 1.4 * pull,
        ltft_b2_pct=2.6 + 1.2 * pull,
        active_map=2,
    )


def _sample_track(t: float) -> TelemetrySample:
    # Continuous lap wave across 20s AFR graph (dips rich under WOT, rises toward warn_high on lift)
    phase = 2.0 * math.pi * (t / 12.0)
    wot = 0.5 + 0.5 * math.sin(phase)
    overrun = max(0.0, math.sin(phase - 1.4)) ** 2
    afr = 13.4 - 2.1 * wot + 2.75 * overrun + 0.15 * math.sin(phase * 3.0)
    oil = 109.0 + 14.5 * (0.5 + 0.5 * math.cos(phase * 0.5))
    thr = max(6.0, min(100.0, 12.0 + 88.0 * wot - 10.0 * overrun))
    return TelemetrySample(
        rpm=3200.0 + 4200.0 * wot,
        speed_kmh=85.0 + 115.0 * wot,
        gear=3 if wot < 0.5 else 4,
        throttle_pct=thr,
        water_temp_c=92.0 + 4.0 * wot,
        oil_temp_c=oil,
        iat_c=36.0 + 8.0 * wot,
        engine_load_pct=42.0 + 68.0 * wot,
        ign_timing_deg=26.0 - 12.0 * wot,
        maf_gs=48.0 + 232.0 * wot,
        inj_pw_b1_ms=4.0 + 11.4 * wot,
        inj_pw_b2_ms=4.1 + 11.3 * wot,
        afr_b1=afr + 0.04,
        afr_b2=afr - 0.04,
        stft_b1_pct=-2.2 - 5.0 * wot,
        stft_b2_pct=-2.0 - 4.8 * wot,
        ltft_b1_pct=2.8 + 1.1 * wot,
        ltft_b2_pct=2.9 + 1.0 * wot,
        active_map=2,
    )


def _sample_fuel_tuning(t: float) -> TelemetrySample:
    phase = 2.0 * math.pi * (t / 17.0)
    load_wave = 0.5 - 0.5 * math.cos(phase)
    afr = 14.7 - 3.3 * load_wave + 0.1 * math.sin(phase * 2.0)
    maf = 32.0 + 252.0 * load_wave
    stft = -0.8 - 7.4 * load_wave + 0.6 * math.sin(phase * 3.0)
    ltft = 2.2 + 1.8 * load_wave
    pw = 2.9 + 12.4 * load_wave
    return TelemetrySample(
        rpm=2100.0 + 5100.0 * load_wave,
        speed_kmh=60.0 + 108.0 * load_wave,
        gear=3 if load_wave < 0.55 else 4,
        throttle_pct=15.0 + 84.0 * load_wave,
        water_temp_c=90.0 + 3.0 * load_wave,
        oil_temp_c=102.0 + 12.0 * load_wave,
        iat_c=34.0 + 7.0 * load_wave,
        engine_load_pct=34.0 + 78.0 * load_wave,
        ign_timing_deg=31.0 - 17.0 * load_wave,
        maf_gs=maf,
        inj_pw_b1_ms=pw,
        inj_pw_b2_ms=pw + 0.15,
        afr_b1=afr + 0.05,
        afr_b2=afr - 0.05,
        stft_b1_pct=stft + 0.2,
        stft_b2_pct=stft - 0.2,
        ltft_b1_pct=ltft,
        ltft_b2_pct=ltft + 0.2,
        active_map=2,
    )


def _sample_monitor(t: float) -> TelemetrySample:
    # Dynamic 14-channel pull with live AFR (<11.0) and KNOCK CNT (>=1) table warnings
    pull = math.exp(-(((t - 18.0) / 8.5) ** 2))
    spd = 62.0 + 114.0 * pull
    gear = 2 if spd < 85.0 else (3 if spd < 130.0 else 4)
    afr = 14.5 - 3.75 * pull + 0.08 * math.sin(t * 1.7)
    knock = 2 if pull > 0.55 else (1 if pull > 0.35 else 0)
    return TelemetrySample(
        rpm=2600.0 + 4600.0 * pull,
        speed_kmh=spd,
        gear=gear,
        throttle_pct=22.0 + 77.0 * pull,
        brake_pct=0.0 if pull > 0.15 else 18.0 * max(0.0, math.sin(t * 0.8)),
        water_temp_c=90.0 + 4.0 * pull,
        oil_temp_c=99.0 + 12.0 * pull,
        iat_c=33.0 + 7.0 * pull,
        battery_v=14.1 + 0.1 * math.sin(t * 0.7),
        engine_load_pct=40.0 + 72.0 * pull,
        ign_timing_deg=29.0 - 11.0 * pull,
        maf_gs=42.0 + 235.0 * pull,
        knock_count=knock,
        inj_pw_b1_ms=3.6 + 11.5 * pull,
        inj_pw_b2_ms=3.7 + 11.6 * pull,
        afr_b1=afr + 0.1,
        afr_b2=afr - 0.1,
        stft_b1_pct=-1.2 - 3.2 * pull,
        stft_b2_pct=-1.0 - 3.0 * pull,
        ltft_b1_pct=2.5 + 0.6 * pull,
        ltft_b2_pct=2.7 + 0.5 * pull,
        active_map=2,
    )


def _sample_ecu_control(t: float) -> TelemetrySample:
    # Step live ECU map 1 -> 2 -> 3, Launch Control IDLE -> ACTIVE -> COOLDOWN -> IDLE,
    # and Rotational Idle OFF -> ACTIVE evenly across ~38s (~20 frames at ~1.9s/frame).
    if t < 11.0:
        active_map = 1
        launch_phase = 0
        rot_idle = False
    elif t < 24.0:
        active_map = 2
        launch_phase = 1
        rot_idle = True
    elif t < 30.0:
        active_map = 3
        launch_phase = 2
        rot_idle = True
    else:
        active_map = 3
        launch_phase = 0
        rot_idle = True

    breathe = 0.5 + 0.5 * math.sin(t * 0.9)
    afr = 14.6 - 1.4 * breathe if active_map == 2 else 14.5 - 0.3 * breathe
    return TelemetrySample(
        rpm=900.0 + (2600.0 if launch_phase == 1 else 250.0 * breathe),
        speed_kmh=0.0,
        gear=0,
        throttle_pct=4.0 + (45.0 if launch_phase == 1 else 3.0 * breathe),
        water_temp_c=88.0 + 3.0 * (t / 38.0),
        oil_temp_c=91.0 + 6.0 * (t / 38.0),
        iat_c=31.0 + 3.0 * breathe,
        battery_v=14.0 + 0.1 * breathe,
        engine_load_pct=22.0 + 20.0 * breathe,
        ign_timing_deg=16.0 - 4.0 * breathe,
        maf_gs=12.0 + 18.0 * breathe,
        inj_pw_b1_ms=2.4 + 1.1 * breathe,
        inj_pw_b2_ms=2.4 + 1.1 * breathe,
        afr_b1=afr + 0.05,
        afr_b2=afr - 0.05,
        stft_b1_pct=-2.4 * breathe,
        stft_b2_pct=-2.2 * breathe,
        ltft_b1_pct=1.7,
        ltft_b2_pct=1.7,
        active_map=active_map,
        launch_phase=launch_phase,
        rot_idle_active=rot_idle,
        autostart_enabled=True,
        ecu_online=True,
    )


def _sample_accel_timer(t: float) -> TelemetrySample:
    # Standing-start run paced for ~18 frames (~34s wall time at ~1.9s/frame):
    #   0.0..2.2s:  0.0 km/h (READY / ARMED)
    #   2.2..24.0s: 0 -> 212 km/h (0-60 ~2.8s, 0-100 ~5.3s, 0-400m ~13.5s, 100-200 ~11.8s)
    #   24.0..32.0s: hold 212 km/h so DONE + all 4 splits remain readable for ~4-5 GIF frames
    if t < 2.2:
        spd = 0.0
        gear = 1
        thr = 0.0
    else:
        dt = t - 2.2
        v_raw = 250.0 * (1.0 - math.exp(-dt / 11.2))
        spd = min(214.0, v_raw * (0.94 + 0.06 * _smoothstep(dt / 2.2)))
        if spd < 62.0:
            gear = 1
        elif spd < 108.0:
            gear = 2
        elif spd < 156.0:
            gear = 3
        elif spd < 204.0:
            gear = 4
        else:
            gear = 5
        thr = 100.0 if spd < 212.0 else 68.0

    pull = min(1.0, spd / 200.0)
    return TelemetrySample(
        rpm=1050.0 if spd == 0.0 else 4200.0 + 3100.0 * ((spd % 48.0) / 48.0),
        speed_kmh=spd,
        gear=gear,
        throttle_pct=thr,
        water_temp_c=91.0,
        oil_temp_c=104.0 + 10.0 * pull,
        iat_c=35.0,
        battery_v=14.1,
        engine_load_pct=28.0 + 82.0 * (1.0 if thr > 90.0 else 0.3),
        ign_timing_deg=18.0 + 6.0 * (1.0 - pull),
        maf_gs=24.0 + 250.0 * (thr / 100.0),
        inj_pw_b1_ms=3.0 + 12.0 * (thr / 100.0),
        inj_pw_b2_ms=3.0 + 12.0 * (thr / 100.0),
        afr_b1=14.6 - 2.9 * (thr / 100.0),
        afr_b2=14.6 - 2.9 * (thr / 100.0),
        active_map=2,
    )


_SCENE_SAMPLERS = {
    "street": _sample_street,
    "track": _sample_track,
    "fuel_tuning": _sample_fuel_tuning,
    "monitor": _sample_monitor,
    "ecu_control": _sample_ecu_control,
    "accel_timer": _sample_accel_timer,
}


def generate_scene_schedule(scene: DemoSceneSpec) -> list[list[tuple[int, bytes]]]:
    """Generate a deterministic list of CAN frame batches at scene.sample_hz."""
    sampler = _SCENE_SAMPLERS.get(scene.name)
    if sampler is None:
        raise ValueError(f"Unknown demo scene: {scene.name}")
    num_ticks = max(1, round(scene.duration_seconds * scene.sample_hz))
    dt = 1.0 / scene.sample_hz
    return [encode_telemetry_frames(sampler(i * dt)) for i in range(num_ticks)]

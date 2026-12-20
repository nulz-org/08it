#!/usr/bin/env python3
"""Replay PCAN .trc captures onto a bench V-CAN bus via PCANBasic (Windows/macOS/Linux).

Supports:
- Native PCAN .trc v1.1 and v2.1 captures (standalone parser; zero external dependencies
  when copied to Windows).
- Direct PCAN-USB 500 kbps output through `PCANBasic.dll` (Windows `WinDLL`),
  `/usr/local/lib/libPCBUSB.dylib` (macOS), or `libpcanbasic.so` (Linux).
- Automatic v12.12.2 Profile 10 single-ID `0x6F0` (11-page multiplexed) to
  JK08A CAN Telemetry v3 Multi-ID (`0x6F0..0x6F7`) upconversion so
  existing pre-v3 V36 ride captures drive all custom MFD gauges on the bench
  alongside stock V36 bus frames.
- `--export-trc <out.trc>` to write a compact, already v3-upconverted PCAN `.trc` v1.1
  file playable either by this script or directly in PEAK PCAN-View / PCAN-Explorer.
- Offline `--dry-run` mode for verifying timing, ID mix, and decoded values
  without a PCAN adapter attached.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass, field
from pathlib import Path
import struct
import sys
import time
from typing import Callable, Iterable, Iterator

def parse_trc_lines(lines: Iterable[str]) -> Iterable[tuple[float, int, int, bytes]]:
    """Yield (timestamp_ms, can_id, dlc, payload) from PCAN .trc v1.1 or v2.1 lines."""
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        parts = line.split()
        try:
            if len(parts) >= 5 and parts[2] in ("Rx", "Tx"):
                ts = float(parts[1])
                cid = int(parts[3], 16)
                dlc = int(parts[4])
                payload = bytes(int(h, 16) for h in parts[5 : 5 + dlc])
            elif len(parts) >= 6 and parts[2] == "DT":
                ts = float(parts[1])
                cid = int(parts[3], 16)
                dlc = int(parts[5])
                payload = bytes(int(h, 16) for h in parts[6 : 6 + dlc])
            else:
                continue
        except ValueError:
            continue
        if len(payload) == dlc:
            yield ts, cid, dlc, payload


def default_pcan_library(platform: str | None = None) -> str:
    """Return default PCAN-Basic shared library name/path for the host OS."""
    plat = sys.platform if platform is None else platform
    if plat == "win32":
        return "PCANBasic.dll"
    if plat == "darwin":
        return "/usr/local/lib/libPCBUSB.dylib"
    return "libpcanbasic.so"


DEFAULT_PCBUSB_LIB = default_pcan_library()

# PCANBasic / MacCAN constants
PCAN_USBBUS_BASE = 0x50
PCAN_USBBUS_COUNT = 8
PCAN_BAUD_500K = 0x001C
PCAN_BAUD_250K = 0x011C
PCAN_BAUD_125K = 0x031C
PCAN_MESSAGE_STANDARD = 0x00
PCAN_MESSAGE_EXTENDED = 0x02
PCAN_CHANNEL_CONDITION = 0x0D
PCAN_CHANNEL_AVAILABLE = 0x01
PCAN_CHANNEL_OCCUPIED = 0x02
PCAN_ERROR_OK = 0x00000
PCAN_ERROR_QXMTFULL = 0x00080

BAUD_MAP: dict[int, int] = {
    500000: PCAN_BAUD_500K,
    250000: PCAN_BAUD_250K,
    125000: PCAN_BAUD_125K,
}

# Stock 08IT MFD + V36 chassis + JK08A Telemetry v3 IDs
MFD_RELEVANT_IDS: frozenset[int] = frozenset(
    {
        0x002,  # Steering angle
        0x174,  # TCM gear
        0x180,  # ECM RPM / throttle
        0x280,  # Vehicle speed
        0x284,  # Front wheel speeds
        0x285,  # Rear wheel speeds
        0x292,  # VDC brake/G (R35 stock)
        0x2A0,  # VDC lat G / yaw
        0x2B4,  # V36 ABS master cylinder brake pressure
        0x2D5,  # R35 boost / manifold (stock)
        0x2DE,  # ABS/TCS status
        0x354,  # Vehicle speed / brake switch
        0x355,  # Cluster speed / fuel
        0x421,  # PRND selector
        0x551,  # ECM coolant temp
        0x580,  # ECM oil temp / fuel economy (R35 stock)
        0x59A,  # Trans temp (R35 stock)
        0x5C5,  # Odometer
        0x6F0,  # JK08A v3 frame 0 (BFS, load, APC, final timing, knock state)
        0x6F1,  # JK08A v3 frame 1 (MAF total, throttle target/abs, fuel inhibit, knock cnt/mask)
        0x6F2,  # JK08A v3 frame 2 (inj PW B1/B2, request flow, knock surface, RL phase)
        0x6F3,  # JK08A v3 frame 3 (AFR B1/B2, AF state, alpha-N, active map)
        0x6F4,  # JK08A v3 frame 4 (knock margins ch1/ch2/ch4/ch6)
        0x6F5,  # JK08A v3 frame 5 (intake/exhaust CVTC target/actual/duty)
        0x6F6,  # JK08A v3 frame 6 (MAF voltage B1/B2, STFT B1/B2)
        0x6F7,  # JK08A v3 frame 7 (IAT, oil temp, battery V, RL abort, LTFT B1/B2)
        0x6F8,  # JK08A v3 frame 8 (health/status)
    }
)

# Minimal V36 08IT MFD active CAN ID set (17 IDs: drops unused 100 Hz ABS/wheel/R35 stock IDs).
V36_MFD_IDS: frozenset[int] = frozenset(
    {
        0x002,  # Steering angle
        0x174,  # TCM gear
        0x180,  # ECM RPM / throttle
        0x280,  # Vehicle speed (Speed + Accel Timer + Long G)
        0x2A0,  # VDC lat G / yaw
        0x2B4,  # V36 ABS master cylinder brake pressure
        0x421,  # PRND selector
        0x551,  # ECM coolant temp
        0x6F0,  # JK08A v3 frame 0 (Load, timing, knock)
        0x6F1,  # JK08A v3 frame 1 (MAF, throttle, knock cnt)
        0x6F2,  # JK08A v3 frame 2 (Inj PW, RL phase)
        0x6F3,  # JK08A v3 frame 3 (AFR B1/B2, active map)
        0x6F4,  # JK08A v3 frame 4 (Knock margins)
        0x6F5,  # JK08A v3 frame 5 (CVTC)
        0x6F6,  # JK08A v3 frame 6 (MAF V, STFT)
        0x6F7,  # JK08A v3 frame 7 (IAT, oil temp, battery V, LTFT)
        0x6F8,  # JK08A v3 frame 8 (ECU status/ACK)
    }
)

# Per-ID rate budget (~130 fps max total) tuned for macOS libPCBUSB synchronous CAN_Write (~145 fps ceiling)
# so playback stays locked at exact 1.00x real-time instead of slowing down 6x.
V36_PCAN_RATE_BUDGET_HZ: dict[int, float] = {
    0x6F0: 20.0,
    0x280: 20.0,
    0x6F3: 15.0,
    0x2A0: 10.0,
    0x2B4: 10.0,
    0x6F1: 8.0,
    0x6F2: 8.0,
    0x180: 8.0,
    0x002: 8.0,
    0x6F5: 4.0,
    0x6F6: 4.0,
    0x174: 4.0,
    0x6F8: 4.0,
    0x6F4: 3.0,
    0x6F7: 3.0,
    0x421: 2.0,
    0x551: 2.0,
}


class TPCANMsg(ctypes.Structure):
    """PCANBasic / MacCAN standard CAN 2.0 frame structure."""

    _fields_ = [
        ("ID", ctypes.c_uint32),
        ("MSGTYPE", ctypes.c_uint8),
        ("LEN", ctypes.c_uint8),
        ("DATA", ctypes.c_uint8 * 8),
    ]


class PcanError(RuntimeError):
    """Raised when PCANBasic reports a non-OK PCAN status."""


def _load_pcan_library(lib_path: str) -> ctypes.CDLL:
    """Load PCANBasic.dll (WinDLL on Windows) or libPCBUSB/libpcanbasic (CDLL)."""
    if sys.platform == "win32":
        candidates = [lib_path]
        local_dll = Path(__file__).resolve().with_name("PCANBasic.dll")
        if lib_path == "PCANBasic.dll" and local_dll.is_file():
            candidates.insert(0, str(local_dll))
        last_err: OSError | None = None
        for cand in candidates:
            try:
                return ctypes.WinDLL(cand)
            except OSError as exc:
                last_err = exc
        raise PcanError(
            f"Failed to load {lib_path!r} ({last_err}). "
            "Install PEAK-System PCAN-USB driver + PCAN-Basic (PCANBasic.dll) "
            "or place matching 64-bit/32-bit PCANBasic.dll next to this script."
        ) from last_err
    try:
        return ctypes.CDLL(lib_path)
    except OSError as exc:
        raise PcanError(f"Failed to load PCAN library {lib_path!r}: {exc}") from exc


@contextmanager
def _high_res_timer() -> Iterator[None]:
    """Request 1 ms Windows multimedia timer resolution during live CAN replay."""
    if sys.platform != "win32":
        yield
        return
    winmm = None
    try:
        winmm = ctypes.windll.winmm
        winmm.timeBeginPeriod(1)
    except Exception:
        winmm = None
    try:
        yield
    finally:
        if winmm is not None:
            try:
                winmm.timeEndPeriod(1)
            except Exception:
                pass


class PcanBus:
    """Thin ctypes wrapper over PCANBasic.dll / libPCBUSB.dylib for 11-bit CAN TX."""

    def __init__(
        self,
        channel: int,
        bitrate: int = 500000,
        lib_path: str = DEFAULT_PCBUSB_LIB,
    ) -> None:
        if bitrate not in BAUD_MAP:
            raise ValueError(f"Unsupported bitrate {bitrate}; supported: {sorted(BAUD_MAP)}")
        self.channel = channel
        self.bitrate = bitrate
        self._lib = _load_pcan_library(lib_path)
        self._configure_prototypes()
        self._opened = False

    def _configure_prototypes(self) -> None:
        self._lib.CAN_Initialize.argtypes = [
            ctypes.c_uint16,
            ctypes.c_uint16,
            ctypes.c_uint8,
            ctypes.c_uint32,
            ctypes.c_uint16,
        ]
        self._lib.CAN_Initialize.restype = ctypes.c_uint32

        self._lib.CAN_Uninitialize.argtypes = [ctypes.c_uint16]
        self._lib.CAN_Uninitialize.restype = ctypes.c_uint32

        self._lib.CAN_Write.argtypes = [ctypes.c_uint16, ctypes.POINTER(TPCANMsg)]
        self._lib.CAN_Write.restype = ctypes.c_uint32

        self._lib.CAN_GetValue.argtypes = [
            ctypes.c_uint16,
            ctypes.c_uint8,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        self._lib.CAN_GetValue.restype = ctypes.c_uint32

        if hasattr(self._lib, "CAN_GetErrorText"):
            self._lib.CAN_GetErrorText.argtypes = [
                ctypes.c_uint32,
                ctypes.c_uint16,
                ctypes.c_char_p,
            ]
            self._lib.CAN_GetErrorText.restype = ctypes.c_uint32

    def _format_error(self, status: int) -> str:
        if hasattr(self._lib, "CAN_GetErrorText"):
            buf = ctypes.create_string_buffer(256)
            rc = self._lib.CAN_GetErrorText(
                ctypes.c_uint32(status), ctypes.c_uint16(0x09), buf
            )
            if rc == PCAN_ERROR_OK:
                text = buf.value.decode("ascii", errors="ignore").strip()
                if text:
                    return f"0x{status:05x} ({text})"
        return f"0x{status:05x}"

    @classmethod
    def probe_channels(cls, lib_path: str = DEFAULT_PCBUSB_LIB) -> list[tuple[int, str, int]]:
        """Return list of (handle, name, condition) for attached PCAN-USB channels."""
        lib = _load_pcan_library(lib_path)
        lib.CAN_GetValue.argtypes = [
            ctypes.c_uint16,
            ctypes.c_uint8,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        lib.CAN_GetValue.restype = ctypes.c_uint32
        found: list[tuple[int, str, int]] = []
        for idx in range(1, PCAN_USBBUS_COUNT + 1):
            handle = PCAN_USBBUS_BASE + idx
            cond = ctypes.c_uint32(0)
            st = lib.CAN_GetValue(
                ctypes.c_uint16(handle),
                ctypes.c_uint8(PCAN_CHANNEL_CONDITION),
                ctypes.byref(cond),
                ctypes.c_uint32(4),
            )
            if st == PCAN_ERROR_OK and cond.value != 0:
                found.append((handle, f"PCAN_USBBUS{idx}", int(cond.value)))
        return found

    def open(self) -> None:
        st = self._lib.CAN_Initialize(
            ctypes.c_uint16(self.channel),
            ctypes.c_uint16(BAUD_MAP[self.bitrate]),
            ctypes.c_uint8(0),
            ctypes.c_uint32(0),
            ctypes.c_uint16(0),
        )
        if st != PCAN_ERROR_OK:
            raise PcanError(
                f"CAN_Initialize(0x{self.channel:02x}) failed: {self._format_error(st)}"
            )
        self._opened = True

    def close(self) -> None:
        if self._opened:
            self._lib.CAN_Uninitialize(ctypes.c_uint16(self.channel))
            self._opened = False

    def send(self, can_id: int, data: bytes, *, extended: bool = False) -> None:
        if not self._opened:
            raise PcanError("PCAN channel is not open")
        if len(data) > 8:
            raise ValueError(f"CAN payload exceeds 8 bytes: {len(data)}")
        msg = TPCANMsg()
        msg.ID = can_id
        msg.MSGTYPE = PCAN_MESSAGE_EXTENDED if extended else PCAN_MESSAGE_STANDARD
        msg.LEN = len(data)
        for i, b in enumerate(data):
            msg.DATA[i] = b
        for _ in range(5):
            st = self._lib.CAN_Write(ctypes.c_uint16(self.channel), ctypes.byref(msg))
            if st == PCAN_ERROR_OK:
                return
            if st == PCAN_ERROR_QXMTFULL:
                time.sleep(0.002)
                continue
            raise PcanError(
                f"CAN_Write(0x{can_id:03x}) failed: {self._format_error(st)}"
            )
        raise PcanError(f"CAN_Write(0x{can_id:03x}) TX queue remained full")

    def __enter__(self) -> PcanBus:
        self.open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


@dataclass
class V2ToV3TelemetryUpconverter:
    """Assemble all JK08A CAN Telemetry v3 frames (0x6F0..0x6F7) from
    v12.12.2 Profile 10 single-ID 0x6F0 11-page multiplexed frames.

    Field mapping matches `vq/patches/can-telemetry-schema.json` (commit 06e550bd
    Profile 10 -> HEAD v3 schema_crc16 0x94E7).
    """

    period_6f0_ms: float = 20.0
    period_6f1_ms: float = 20.0
    period_6f2_ms: float = 20.0
    period_6f3_ms: float = 40.0
    period_6f4_ms: float = 40.0
    period_6f5_ms: float = 40.0
    period_6f6_ms: float = 40.0
    period_6f7_ms: float = 80.0

    # Frame 0 (0x6F0) fields
    seq8: int = 0
    bfs_raw: int = 0
    normalized_load_raw: int = 0
    apc_command_raw: int = 110
    final_timing_raw: int = 0
    knock_timing_state_raw: int = 0
    has_frame0: bool = False

    # Frame 1 (0x6F1) fields
    maf_total_raw: int = 0
    throttle_target_ch0_raw: int = 0
    absolute_throttle_raw: int = 0
    fuel_inhibit_mask: int = 0
    knock_count_latched: int = 0
    knock_channel_mask_latched: int = 0
    has_frame1: bool = False

    # Frame 2 (0x6F2) fields
    injection_0_raw: int = 0
    injection_1_raw: int = 0
    request_flow_raw: int = 0
    knock_surface_state: int = 0
    rolling_launch_phase: int = 0
    has_frame2: bool = False

    # Frame 3 (0x6F3) fields
    measured_afr_b1_raw: int = 0
    measured_afr_b2_raw: int = 0
    af_state_factor_raw: int = 0
    alpha_n_flow_raw: int = 0
    active_map_index: int = 0
    has_afr: bool = False
    has_map: bool = False

    # Frame 4 (0x6F4) fields
    knock_margin_ch1_raw: int = 32767
    knock_margin_ch2_raw: int = 32767
    knock_margin_ch4_raw: int = 32767
    knock_margin_ch6_raw: int = 32767
    has_frame4: bool = False

    # Frame 5 (0x6F5) fields
    intake_cvtc_target_raw: int = 128
    intake_cvtc_b1_raw: int = 128
    intake_cvtc_b2_raw: int = 128
    intake_cvtc_duty_b1_raw: int = 0
    intake_cvtc_duty_b2_raw: int = 0
    exhaust_cvtc_target_raw: int = 128
    exhaust_cvtc_b1_raw: int = 128
    exhaust_cvtc_b2_raw: int = 128
    has_frame5: bool = False

    # Frame 6 (0x6F6) fields
    maf_b1_raw: int = 0
    maf_b2_raw: int = 0
    stft_b1_raw: int = 25600  # 0.0% (25600 / 256 - 100)
    stft_b2_raw: int = 25600
    has_frame6: bool = False

    # Frame 7 (0x6F7) fields
    iat_raw: int = 50
    oil_temp_raw: int = 50
    battery_voltage_raw: int = 175
    rl_abort_reason: int = 0
    ltft_b1_raw: int = 25600
    ltft_b2_raw: int = 25600
    has_temps: bool = False

    # Emission clocks (ms in capture timeline)
    _last_6f0_ms: float | None = field(default=None, repr=False)
    _last_6f1_ms: float | None = field(default=None, repr=False)
    _last_6f2_ms: float | None = field(default=None, repr=False)
    _last_6f3_ms: float | None = field(default=None, repr=False)
    _last_6f4_ms: float | None = field(default=None, repr=False)
    _last_6f5_ms: float | None = field(default=None, repr=False)
    _last_6f6_ms: float | None = field(default=None, repr=False)
    _last_6f7_ms: float | None = field(default=None, repr=False)

    def feed_v2_6f0(self, ts_ms: float, payload: bytes) -> list[tuple[int, bytes]]:
        """Ingest one v12.12.2 0x6F0 page and emit any due v3 frames (0x6F0..0x6F7)."""
        if len(payload) != 8:
            return []
        page = payload[0] & 0x0F

        if page == 0:
            self.request_flow_raw = struct.unpack_from(">H", payload, 3)[0]
            self.final_timing_raw = struct.unpack_from(">b", payload, 5)[0]
            self.apc_command_raw = payload[6]
            self.fuel_inhibit_mask = payload[7]
            self.has_frame0 = True
        elif page == 1:
            self.maf_b1_raw = struct.unpack_from(">H", payload, 1)[0]
            self.maf_b2_raw = struct.unpack_from(">H", payload, 3)[0]
            self.maf_total_raw = struct.unpack_from(">H", payload, 5)[0]
            self.normalized_load_raw = payload[7]
            self.has_frame1 = True
            self.has_frame6 = True
        elif page == 2:
            self.bfs_raw = struct.unpack_from(">H", payload, 1)[0]
            self.rolling_launch_phase = payload[3]
            self.injection_0_raw = struct.unpack_from(">H", payload, 4)[0]
            self.injection_1_raw = struct.unpack_from(">H", payload, 6)[0]
            self.has_frame2 = True
        elif page == 3:
            self.exhaust_cvtc_b1_raw = payload[6]
            self.has_frame5 = True
        elif page == 4:
            self.knock_timing_state_raw = struct.unpack_from(">h", payload, 3)[0]
            self.knock_surface_state = payload[5]
            self.knock_count_latched = payload[6]
            self.knock_channel_mask_latched = payload[7]
            self.has_frame1 = True
        elif page == 5:
            self.absolute_throttle_raw = payload[7]
            self.has_frame1 = True
        elif page == 6:
            self.intake_cvtc_b1_raw = payload[3]
            self.intake_cvtc_b2_raw = payload[4]
            self.intake_cvtc_target_raw = payload[5]
            self.exhaust_cvtc_target_raw = payload[6]
            self.has_frame5 = True
        elif page == 8:
            self.throttle_target_ch0_raw = struct.unpack_from(">H", payload, 3)[0]
            self.exhaust_cvtc_b2_raw = payload[7]
            self.has_frame1 = True
            self.has_frame5 = True
        elif page == 9:
            tag = payload[1]
            if tag == 1:
                self.stft_b1_raw = struct.unpack_from(">h", payload, 2)[0]
                self.stft_b2_raw = struct.unpack_from(">h", payload, 4)[0]
                self.intake_cvtc_duty_b1_raw = payload[6]
                self.intake_cvtc_duty_b2_raw = payload[7]
                self.has_frame6 = True
                self.has_frame5 = True
            elif tag == 2:
                self.ltft_b1_raw = struct.unpack_from(">h", payload, 2)[0]
                self.ltft_b2_raw = struct.unpack_from(">h", payload, 4)[0]
                self.active_map_index = payload[6]
                self.alpha_n_flow_raw = payload[7]
                self.has_map = True
            elif tag == 4:
                self.knock_margin_ch1_raw = struct.unpack_from(">h", payload, 2)[0]
                self.knock_margin_ch2_raw = struct.unpack_from(">h", payload, 4)[0]
                self.has_frame4 = True
        elif page == 10:
            tag = payload[1]
            if tag == 0:
                self.rl_abort_reason = payload[2]
                self.battery_voltage_raw = payload[3]
            elif tag == 1:
                self.iat_raw = payload[2]
                self.oil_temp_raw = payload[3]
                self.af_state_factor_raw = struct.unpack_from(">H", payload, 4)[0]
                self.has_temps = True
            elif tag == 2:
                self.measured_afr_b1_raw = struct.unpack_from(">H", payload, 2)[0]
                self.measured_afr_b2_raw = struct.unpack_from(">H", payload, 4)[0]
                self.has_afr = True
            elif tag == 4:
                self.knock_margin_ch4_raw = struct.unpack_from(">h", payload, 2)[0]
                self.knock_margin_ch6_raw = struct.unpack_from(">h", payload, 6)[0]
                self.has_frame4 = True

        out: list[tuple[int, bytes]] = []
        if self.has_frame0 and (
            self._last_6f0_ms is None or ts_ms - self._last_6f0_ms >= self.period_6f0_ms
        ):
            self._last_6f0_ms = ts_ms
            self.seq8 = (self.seq8 + 1) & 0xFF
            f0 = struct.pack(
                ">BHBBbh",
                self.seq8,
                self.bfs_raw,
                self.normalized_load_raw,
                self.apc_command_raw,
                self.final_timing_raw,
                self.knock_timing_state_raw,
            )
            out.append((0x6F0, f0))

        if self.has_frame1 and (
            self._last_6f1_ms is None or ts_ms - self._last_6f1_ms >= self.period_6f1_ms
        ):
            self._last_6f1_ms = ts_ms
            f1 = struct.pack(
                ">HHBBBB",
                self.maf_total_raw,
                self.throttle_target_ch0_raw,
                self.absolute_throttle_raw,
                self.fuel_inhibit_mask,
                self.knock_count_latched,
                self.knock_channel_mask_latched,
            )
            out.append((0x6F1, f1))

        if self.has_frame2 and (
            self._last_6f2_ms is None or ts_ms - self._last_6f2_ms >= self.period_6f2_ms
        ):
            self._last_6f2_ms = ts_ms
            f2 = struct.pack(
                ">HHHBB",
                self.injection_0_raw,
                self.injection_1_raw,
                self.request_flow_raw,
                self.knock_surface_state,
                self.rolling_launch_phase,
            )
            out.append((0x6F2, f2))

        if (self.has_afr or self.has_map) and (
            self._last_6f3_ms is None or ts_ms - self._last_6f3_ms >= self.period_6f3_ms
        ):
            self._last_6f3_ms = ts_ms
            f3 = struct.pack(
                ">HHHBB",
                self.measured_afr_b1_raw,
                self.measured_afr_b2_raw,
                self.af_state_factor_raw,
                self.alpha_n_flow_raw,
                self.active_map_index,
            )
            out.append((0x6F3, f3))

        if self.has_frame4 and (
            self._last_6f4_ms is None or ts_ms - self._last_6f4_ms >= self.period_6f4_ms
        ):
            self._last_6f4_ms = ts_ms
            f4 = struct.pack(
                ">hhhh",
                self.knock_margin_ch1_raw,
                self.knock_margin_ch2_raw,
                self.knock_margin_ch4_raw,
                self.knock_margin_ch6_raw,
            )
            out.append((0x6F4, f4))

        if self.has_frame5 and (
            self._last_6f5_ms is None or ts_ms - self._last_6f5_ms >= self.period_6f5_ms
        ):
            self._last_6f5_ms = ts_ms
            f5 = struct.pack(
                ">BBBBBBBB",
                self.intake_cvtc_target_raw,
                self.intake_cvtc_b1_raw,
                self.intake_cvtc_b2_raw,
                self.intake_cvtc_duty_b1_raw,
                self.intake_cvtc_duty_b2_raw,
                self.exhaust_cvtc_target_raw,
                self.exhaust_cvtc_b1_raw,
                self.exhaust_cvtc_b2_raw,
            )
            out.append((0x6F5, f5))

        if self.has_frame6 and (
            self._last_6f6_ms is None or ts_ms - self._last_6f6_ms >= self.period_6f6_ms
        ):
            self._last_6f6_ms = ts_ms
            f6 = struct.pack(
                ">HHhh",
                self.maf_b1_raw,
                self.maf_b2_raw,
                self.stft_b1_raw,
                self.stft_b2_raw,
            )
            out.append((0x6F6, f6))

        if self.has_temps and (
            self._last_6f7_ms is None or ts_ms - self._last_6f7_ms >= self.period_6f7_ms
        ):
            self._last_6f7_ms = ts_ms
            f7 = struct.pack(
                ">BBBBhh",
                self.iat_raw,
                self.oil_temp_raw,
                self.battery_voltage_raw,
                self.rl_abort_reason,
                self.ltft_b1_raw,
                self.ltft_b2_raw,
            )
            out.append((0x6F7, f7))

        return out


def detect_v2_multiplexed_6f0(trc_path: Path, sample_limit: int = 50000) -> bool:
    """Return True if the capture has v2 0x6F0 pages 0..10 only and zero native v3 0x6F1..0x6F7."""
    pages_seen: set[int] = set()
    has_v3 = False
    with trc_path.open("r", encoding="utf-8", errors="ignore") as fh:
        for i, (_ts, cid, dlc, payload) in enumerate(parse_trc_lines(fh)):
            if 0x6F1 <= cid <= 0x6F7:
                has_v3 = True
                break
            if cid == 0x6F0 and dlc == 8:
                pages_seen.add(payload[0] & 0x0F)
            if i >= sample_limit:
                break
    return (
        (not has_v3)
        and len(pages_seen) >= 8
        and pages_seen.issubset(range(11))
        and {0, 1, 9, 10}.issubset(pages_seen)
    )


def iter_replay_frames(
    trc_path: Path,
    *,
    start_sec: float = 0.0,
    duration_sec: float | None = None,
    allowed_ids: frozenset[int] | None = MFD_RELEVANT_IDS,
    upconvert_v2: bool = False,
) -> Iterator[tuple[float, int, bytes]]:
    """Yield (relative_ts_ms, can_id, payload) ready for bus TX."""
    up = V2ToV3TelemetryUpconverter() if upconvert_v2 else None
    t0_ms: float | None = None
    start_ms = max(0.0, start_sec * 1000.0)
    end_ms = None if duration_sec is None else start_ms + max(0.0, duration_sec * 1000.0)

    with trc_path.open("r", encoding="utf-8", errors="ignore") as fh:
        for ts_ms, cid, _dlc, payload in parse_trc_lines(fh):
            if t0_ms is None:
                t0_ms = ts_ms
            rel_ms = ts_ms - t0_ms
            if rel_ms < start_ms:
                # Still prime upconverter state before window start so 0x6F3/0x6F7 are warm at t=0.
                if up is not None and cid == 0x6F0:
                    up.feed_v2_6f0(rel_ms, payload)
                continue
            if end_ms is not None and rel_ms > end_ms:
                break

            window_ms = rel_ms - start_ms
            if up is not None and cid == 0x6F0:
                for out_id, out_payload in up.feed_v2_6f0(rel_ms, payload):
                    if allowed_ids is None or out_id in allowed_ids:
                        yield window_ms, out_id, out_payload
                continue

            if allowed_ids is not None and cid not in allowed_ids:
                continue
            yield window_ms, cid, payload


def parse_channel_name(value: str) -> int:
    text = value.strip().upper()
    if text.startswith("PCAN_USBBUS"):
        idx = int(text.removeprefix("PCAN_USBBUS"))
        if 1 <= idx <= PCAN_USBBUS_COUNT:
            return PCAN_USBBUS_BASE + idx
    if text.startswith("0X"):
        return int(text, 16)
    raise ValueError(f"Unsupported PCAN channel {value!r} (expected PCAN_USBBUS1..8)")


def export_trc_v11(
    frames: Iterable[tuple[float, int, bytes]],
    out_path: Path,
) -> dict[int, int]:
    """Write frames in standard PEAK PCAN .trc v1.1 format (playable in PCAN-View & player)."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    counts: dict[int, int] = {}
    with out_path.open("w", encoding="ascii", newline="\r\n") as fh:
        fh.write(";$FILEVERSION=1.1\n")
        fh.write(";$STARTTIME=46000.0\n")
        fh.write(";   Generated by bench_can_trc_player.py (V36 08IT MFD + JK08A Telemetry v3)\n")
        fh.write(";---+--   ----+----  --+--  ----+---  +  -+ -- -- -- -- -- -- --\n")
        for msg_no, (rel_ms, cid, payload) in enumerate(frames, start=1):
            hex_bytes = " ".join(f"{b:02X}" for b in payload)
            fh.write(
                f"{msg_no:7d}) {rel_ms:10.1f}  Rx         {cid:04X}  {len(payload)}  {hex_bytes}\n"
            )
            counts[cid] = counts.get(cid, 0) + 1
    return counts


def replay_stream(
    frames: Iterable[tuple[float, int, bytes]],
    send_fn: Callable[[int, bytes], None],
    *,
    speed: float = 1.0,
    realtime: bool = True,
    per_id_min_interval_ms: dict[int, float] | None = None,
    drop_stale_ms: float | None = 50.0,
    progress_interval_s: float = 2.0,
    progress_fn: Callable[[str], None] | None = None,
) -> dict[int, int]:
    """Send frames paced to their relative timestamps, returning per-ID TX counts.

    When ``per_id_min_interval_ms`` is provided, frames for a given CAN ID arriving
    faster than its interval are decimated to stay within adapter TX bandwidth.
    When ``realtime=True`` and ``drop_stale_ms`` is set, frames falling more than
    ``drop_stale_ms`` behind wall-clock are coalesced per CAN ID so playback stays
    locked at ``speed`` (e.g. 1.00x real-time) instead of running in slow motion.
    """
    if speed <= 0:
        raise ValueError("speed must be positive")
    counts: dict[int, int] = {}
    last_sent_ms: dict[int, float] = {}
    stale_latest: dict[int, tuple[float, bytes]] = {}
    wall_start = time.monotonic()
    last_report = wall_start
    total = 0
    dropped = 0
    stale_limit_s = (drop_stale_ms / 1000.0) if (realtime and drop_stale_ms is not None and drop_stale_ms > 0) else None

    def _emit(cid: int, rel_ms: float, payload: bytes) -> None:
        nonlocal total
        send_fn(cid, payload)
        counts[cid] = counts.get(cid, 0) + 1
        last_sent_ms[cid] = rel_ms
        total += 1

    with _high_res_timer():
        for rel_ms, cid, payload in frames:
            if per_id_min_interval_ms is not None:
                min_iv = per_id_min_interval_ms.get(cid)
                if min_iv is not None:
                    prev_ms = last_sent_ms.get(cid)
                    if prev_ms is not None and (rel_ms - prev_ms) < min_iv:
                        continue

            if realtime:
                target_s = (rel_ms / 1000.0) / speed
                now = time.monotonic()
                delay = target_s - (now - wall_start)
                if stale_limit_s is not None and delay < -stale_limit_s:
                    stale_latest[cid] = (rel_ms, payload)
                    dropped += 1
                    continue
                if stale_latest:
                    # Flush latest coalesced value per ID (except current cid which is emitted right after)
                    for scid, (srel, spay) in list(stale_latest.items()):
                        if scid != cid:
                            _emit(scid, srel, spay)
                    stale_latest.clear()
                    delay = target_s - (time.monotonic() - wall_start)
                if delay > 0.002:
                    time.sleep(delay - 0.001)
                while (time.monotonic() - wall_start) < target_s:
                    pass
            _emit(cid, rel_ms, payload)
            if progress_fn is not None:
                now = time.monotonic()
                if now - last_report >= progress_interval_s:
                    last_report = now
                    elapsed = now - wall_start
                    rate = total / elapsed if elapsed > 0 else 0.0
                    rt_x = (rel_ms / 1000.0) / elapsed if elapsed > 0 else 0.0
                    progress_fn(
                        f"[tx] t={rel_ms / 1000.0:6.1f}s ({rt_x:4.2f}x)  sent={total:7d} frames ({rate:5.0f} fps, drop={dropped})  "
                        f"6F0={counts.get(0x6F0, 0)} 6F3={counts.get(0x6F3, 0)} "
                        f"6F7={counts.get(0x6F7, 0)} 551={counts.get(0x551, 0)} 2B4={counts.get(0x2B4, 0)}"
                    )

        if stale_latest:
            for scid, (srel, spay) in stale_latest.items():
                _emit(scid, srel, spay)

    return counts


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Replay PCAN .trc captures onto V-CAN via PCANBasic (Windows/macOS/Linux)"
    )
    p.add_argument("trc_path", nargs="?", type=Path, help="Path to PCAN .trc capture")
    p.add_argument("--probe", action="store_true", help="List attached PCAN-USB channels and exit")
    p.add_argument("--channel", default="auto", help="PCAN channel (auto or PCAN_USBBUS1..8)")
    p.add_argument("--bitrate", type=int, default=500000, choices=sorted(BAUD_MAP))
    p.add_argument(
        "--profile",
        choices=("v36", "mfd", "all"),
        default="v36",
        help="CAN ID filter profile (v36=17 active V36 MFD IDs w/ macOS PCAN budget, mfd=27 IDs, all=unfiltered)",
    )
    p.add_argument(
        "--rate-limit",
        choices=("auto", "on", "off"),
        default="auto",
        help="Per-ID rate decimation to stay within adapter TX ceiling (auto=on for macOS/v36)",
    )
    p.add_argument(
        "--drop-stale-ms",
        type=float,
        default=50.0,
        help="Coalesce/drop stale frames lagging wall-clock by >N ms (0 disables)",
    )
    p.add_argument(
        "--upconvert-v2",
        choices=("auto", "on", "off"),
        default="auto",
        help="Upconvert v12.12.2 multiplexed 0x6F0 to v3 0x6F0..0x6F7",
    )
    p.add_argument("--start-sec", type=float, default=0.0, help="Start offset in capture (seconds)")
    p.add_argument("--duration-sec", type=float, default=None, help="Stop after N seconds of capture")
    p.add_argument("--speed", type=float, default=1.0, help="Playback speed multiplier (default 1.0)")
    p.add_argument("--loop", action="store_true", help="Loop the selected window until Ctrl-C")
    p.add_argument("--dry-run", action="store_true", help="Decode and count frames without opening PCAN")
    p.add_argument(
        "--export-trc",
        type=Path,
        default=None,
        help="Write filtered/upconverted PCAN .trc v1.1 file and exit (no PCAN hardware needed)",
    )
    p.add_argument(
        "--lib-path",
        default=DEFAULT_PCBUSB_LIB,
        help="Path to PCANBasic.dll (Windows) or libPCBUSB.dylib (macOS)",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.probe:
        channels = PcanBus.probe_channels(args.lib_path)
        if not channels:
            print("No PCAN-USB channels detected.")
            return 1
        for handle, name, cond in channels:
            status = "AVAILABLE" if (cond & PCAN_CHANNEL_AVAILABLE) else f"cond=0x{cond:x}"
            print(f"{name} (0x{handle:02x}): {status}")
        return 0

    if args.trc_path is None:
        print("error: trc_path is required unless --probe is passed", file=sys.stderr)
        return 2
    if not args.trc_path.is_file():
        print(f"error: TRC file not found: {args.trc_path}", file=sys.stderr)
        return 2

    if args.upconvert_v2 == "auto":
        upconvert = detect_v2_multiplexed_6f0(args.trc_path)
    else:
        upconvert = args.upconvert_v2 == "on"

    if args.profile == "v36":
        allowed_ids: frozenset[int] | None = V36_MFD_IDS
    elif args.profile == "mfd":
        allowed_ids = MFD_RELEVANT_IDS
    else:
        allowed_ids = None

    use_rate_limit = (
        args.rate_limit == "on"
        or (args.rate_limit == "auto" and (args.profile == "v36" or sys.platform == "darwin"))
    )
    per_id_min_iv = (
        {cid: 1000.0 / hz for cid, hz in V36_PCAN_RATE_BUDGET_HZ.items()}
        if use_rate_limit
        else None
    )
    drop_stale_ms = args.drop_stale_ms if args.drop_stale_ms > 0 else None
    print(
        f"TRC: {args.trc_path.name} | profile={args.profile} | "
        f"upconvert_v2_to_v3={upconvert} | rate_limit={use_rate_limit} | "
        f"drop_stale_ms={drop_stale_ms} | start={args.start_sec}s | "
        f"duration={args.duration_sec}s | speed={args.speed}x",
        file=sys.stderr,
    )

    if args.export_trc is not None:
        counts = export_trc_v11(
            iter_replay_frames(
                args.trc_path,
                start_sec=args.start_sec,
                duration_sec=args.duration_sec,
                allowed_ids=allowed_ids,
                upconvert_v2=upconvert,
            ),
            args.export_trc,
        )
        print(
            f"Exported {sum(counts.values())} frames across {len(counts)} IDs -> {args.export_trc}"
        )
        for cid in sorted(counts):
            print(f"  0x{cid:03x}: {counts[cid]:7d} frames")
        return 0

    if args.dry_run:
        last_samples: dict[int, bytes] = {}

        def _capture(cid: int, data: bytes) -> None:
            last_samples[cid] = data

        counts = replay_stream(
            iter_replay_frames(
                args.trc_path,
                start_sec=args.start_sec,
                duration_sec=args.duration_sec,
                allowed_ids=allowed_ids,
                upconvert_v2=upconvert,
            ),
            _capture,
            speed=args.speed,
            realtime=False,
        )
        print(f"Dry-run total frames: {sum(counts.values())} across {len(counts)} IDs")
        for cid in sorted(counts):
            sample = last_samples[cid].hex(" ")
            print(f"  0x{cid:03x}: {counts[cid]:7d} frames | last=[{sample}]")
        return 0

    if args.channel == "auto":
        channels = PcanBus.probe_channels(args.lib_path)
        avail = [c for c in channels if c[2] & PCAN_CHANNEL_AVAILABLE]
        if not avail:
            print(
                "error: no available PCAN-USB adapter found (attach PCAN-USB and verify with --probe)",
                file=sys.stderr,
            )
            return 1
        ch_handle, ch_name, _ = avail[0]
    else:
        ch_handle = parse_channel_name(args.channel)
        ch_name = args.channel

    print(f"Opening {ch_name} (0x{ch_handle:02x}) at {args.bitrate} bps...", file=sys.stderr)
    try:
        with PcanBus(ch_handle, bitrate=args.bitrate, lib_path=args.lib_path) as bus:
            loop_idx = 0
            while True:
                loop_idx += 1
                if args.loop:
                    print(f"--- Pass #{loop_idx} ---", file=sys.stderr)
                counts = replay_stream(
                    iter_replay_frames(
                        args.trc_path,
                        start_sec=args.start_sec,
                        duration_sec=args.duration_sec,
                        allowed_ids=allowed_ids,
                        upconvert_v2=upconvert,
                    ),
                    bus.send,
                    speed=args.speed,
                    realtime=True,
                    per_id_min_interval_ms=per_id_min_iv,
                    drop_stale_ms=drop_stale_ms,
                    progress_fn=lambda msg: print(msg, file=sys.stderr),
                )
                print(
                    f"Pass #{loop_idx} complete: {sum(counts.values())} frames sent.",
                    file=sys.stderr,
                )
                if not args.loop:
                    break
    except KeyboardInterrupt:
        print("\nStopped by user.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except PcanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)

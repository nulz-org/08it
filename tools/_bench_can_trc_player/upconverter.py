"""JK08A CAN Telemetry v2 (multiplexed 0x6F0) to v3 (0x6F0..0x6F7) upconverter."""

from __future__ import annotations

from dataclasses import dataclass, field
import struct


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

    def _ingest_page_9(self, payload: bytes) -> None:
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

    def _ingest_page_10(self, payload: bytes) -> None:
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

    def _ingest_low_page(self, page: int, payload: bytes) -> None:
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

    def _ingest_high_page(self, page: int, payload: bytes) -> None:
        if page == 5:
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
            self._ingest_page_9(payload)
        elif page == 10:
            self._ingest_page_10(payload)

    def _ingest_page(self, page: int, payload: bytes) -> None:
        if page <= 4:
            self._ingest_low_page(page, payload)
        else:
            self._ingest_high_page(page, payload)

    def _is_due(self, last_ms: float | None, ts_ms: float, period_ms: float) -> bool:
        return last_ms is None or ts_ms - last_ms >= period_ms

    def _emit_primary_frames(self, ts_ms: float) -> list[tuple[int, bytes]]:
        out: list[tuple[int, bytes]] = []
        if self.has_frame0 and self._is_due(
            self._last_6f0_ms, ts_ms, self.period_6f0_ms
        ):
            self._last_6f0_ms = ts_ms
            self.seq8 = (self.seq8 + 1) & 0xFF
            out.append(
                (
                    0x6F0,
                    struct.pack(
                        ">BHBBbh",
                        self.seq8,
                        self.bfs_raw,
                        self.normalized_load_raw,
                        self.apc_command_raw,
                        self.final_timing_raw,
                        self.knock_timing_state_raw,
                    ),
                )
            )
        if self.has_frame1 and self._is_due(
            self._last_6f1_ms, ts_ms, self.period_6f1_ms
        ):
            self._last_6f1_ms = ts_ms
            out.append(
                (
                    0x6F1,
                    struct.pack(
                        ">HHBBBB",
                        self.maf_total_raw,
                        self.throttle_target_ch0_raw,
                        self.absolute_throttle_raw,
                        self.fuel_inhibit_mask,
                        self.knock_count_latched,
                        self.knock_channel_mask_latched,
                    ),
                )
            )
        if self.has_frame2 and self._is_due(
            self._last_6f2_ms, ts_ms, self.period_6f2_ms
        ):
            self._last_6f2_ms = ts_ms
            out.append(
                (
                    0x6F2,
                    struct.pack(
                        ">HHHBB",
                        self.injection_0_raw,
                        self.injection_1_raw,
                        self.request_flow_raw,
                        self.knock_surface_state,
                        self.rolling_launch_phase,
                    ),
                )
            )
        if (self.has_afr or self.has_map) and self._is_due(
            self._last_6f3_ms, ts_ms, self.period_6f3_ms
        ):
            self._last_6f3_ms = ts_ms
            out.append(
                (
                    0x6F3,
                    struct.pack(
                        ">HHHBB",
                        self.measured_afr_b1_raw,
                        self.measured_afr_b2_raw,
                        self.af_state_factor_raw,
                        self.alpha_n_flow_raw,
                        self.active_map_index,
                    ),
                )
            )
        return out

    def _emit_secondary_frames(self, ts_ms: float) -> list[tuple[int, bytes]]:
        out: list[tuple[int, bytes]] = []
        if self.has_frame4 and self._is_due(
            self._last_6f4_ms, ts_ms, self.period_6f4_ms
        ):
            self._last_6f4_ms = ts_ms
            out.append(
                (
                    0x6F4,
                    struct.pack(
                        ">hhhh",
                        self.knock_margin_ch1_raw,
                        self.knock_margin_ch2_raw,
                        self.knock_margin_ch4_raw,
                        self.knock_margin_ch6_raw,
                    ),
                )
            )
        if self.has_frame5 and self._is_due(
            self._last_6f5_ms, ts_ms, self.period_6f5_ms
        ):
            self._last_6f5_ms = ts_ms
            out.append(
                (
                    0x6F5,
                    struct.pack(
                        ">BBBBBBBB",
                        self.intake_cvtc_target_raw,
                        self.intake_cvtc_b1_raw,
                        self.intake_cvtc_b2_raw,
                        self.intake_cvtc_duty_b1_raw,
                        self.intake_cvtc_duty_b2_raw,
                        self.exhaust_cvtc_target_raw,
                        self.exhaust_cvtc_b1_raw,
                        self.exhaust_cvtc_b2_raw,
                    ),
                )
            )
        if self.has_frame6 and self._is_due(
            self._last_6f6_ms, ts_ms, self.period_6f6_ms
        ):
            self._last_6f6_ms = ts_ms
            out.append(
                (
                    0x6F6,
                    struct.pack(
                        ">HHhh",
                        self.maf_b1_raw,
                        self.maf_b2_raw,
                        self.stft_b1_raw,
                        self.stft_b2_raw,
                    ),
                )
            )
        if self.has_temps and self._is_due(
            self._last_6f7_ms, ts_ms, self.period_6f7_ms
        ):
            self._last_6f7_ms = ts_ms
            out.append(
                (
                    0x6F7,
                    struct.pack(
                        ">BBBBhh",
                        self.iat_raw,
                        self.oil_temp_raw,
                        self.battery_voltage_raw,
                        self.rl_abort_reason,
                        self.ltft_b1_raw,
                        self.ltft_b2_raw,
                    ),
                )
            )
        return out

    def feed_v2_6f0(self, ts_ms: float, payload: bytes) -> list[tuple[int, bytes]]:
        """Ingest one v12.12.2 0x6F0 page and emit any due v3 frames (0x6F0..0x6F7)."""
        if len(payload) != 8:
            return []
        self._ingest_page(payload[0] & 0x0F, payload)
        return [
            *self._emit_primary_frames(ts_ms),
            *self._emit_secondary_frames(ts_ms),
        ]

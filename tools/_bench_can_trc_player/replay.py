"""TRC parsing, ID profiles, export, and paced replay engine."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from tools._bench_can_trc_player.pcan import high_res_timer
from tools._bench_can_trc_player.upconverter import V2ToV3TelemetryUpconverter

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator
    from pathlib import Path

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
    end_ms = (
        None if duration_sec is None else start_ms + max(0.0, duration_sec * 1000.0)
    )

    with trc_path.open("r", encoding="utf-8", errors="ignore") as fh:
        for ts_ms, cid, _dlc, payload in parse_trc_lines(fh):
            if t0_ms is None:
                t0_ms = ts_ms
            rel_ms = ts_ms - t0_ms
            if rel_ms < start_ms:
                # Prime upconverter state before window start so 0x6F3/0x6F7 are warm at t=0.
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
        fh.write(
            ";   Generated by bench_can_trc_player.py (V36 08IT MFD + JK08A Telemetry v3)\n"
        )
        fh.write(";---+--   ----+----  --+--  ----+---  +  -+ -- -- -- -- -- -- --\n")
        for msg_no, (rel_ms, cid, payload) in enumerate(frames, start=1):
            hex_bytes = " ".join(f"{b:02X}" for b in payload)
            fh.write(
                f"{msg_no:7d}) {rel_ms:10.1f}  Rx         {cid:04X}  {len(payload)}  {hex_bytes}\n"
            )
            counts[cid] = counts.get(cid, 0) + 1
    return counts


class _ReplaySession:
    def __init__(  # noqa: PLR0913
        self,
        send_fn: Callable[[int, bytes], None],
        *,
        speed: float,
        realtime: bool,
        per_id_min_interval_ms: dict[int, float] | None,
        drop_stale_ms: float | None,
        progress_interval_s: float,
        progress_fn: Callable[[str], None] | None,
    ) -> None:
        self._send_fn = send_fn
        self._speed = speed
        self._realtime = realtime
        self._min_iv = per_id_min_interval_ms
        self._stale_limit_s = (
            (drop_stale_ms / 1000.0)
            if (realtime and drop_stale_ms is not None and drop_stale_ms > 0)
            else None
        )
        self._progress_interval_s = progress_interval_s
        self._progress_fn = progress_fn
        self.counts: dict[int, int] = {}
        self._last_sent_ms: dict[int, float] = {}
        self._stale_latest: dict[int, tuple[float, bytes]] = {}
        self._wall_start = time.monotonic()
        self._last_report = self._wall_start
        self._total = 0
        self._dropped = 0

    def _emit(self, cid: int, rel_ms: float, payload: bytes) -> None:
        self._send_fn(cid, payload)
        self.counts[cid] = self.counts.get(cid, 0) + 1
        self._last_sent_ms[cid] = rel_ms
        self._total += 1

    def _is_rate_decimated(self, cid: int, rel_ms: float) -> bool:
        if self._min_iv is None:
            return False
        min_iv = self._min_iv.get(cid)
        if min_iv is None:
            return False
        prev_ms = self._last_sent_ms.get(cid)
        return prev_ms is not None and (rel_ms - prev_ms) < min_iv

    def _pace_realtime(self, cid: int, rel_ms: float, payload: bytes) -> bool:
        target_s = (rel_ms / 1000.0) / self._speed
        delay = target_s - (time.monotonic() - self._wall_start)
        if self._stale_limit_s is not None and delay < -self._stale_limit_s:
            self._stale_latest[cid] = (rel_ms, payload)
            self._dropped += 1
            return False
        if self._stale_latest:
            for scid, (srel, spay) in list(self._stale_latest.items()):
                if scid != cid:
                    self._emit(scid, srel, spay)
            self._stale_latest.clear()
            delay = target_s - (time.monotonic() - self._wall_start)
        if delay > 0.002:
            time.sleep(delay - 0.001)
        while (time.monotonic() - self._wall_start) < target_s:
            pass
        return True

    def _maybe_report(self, rel_ms: float) -> None:
        if self._progress_fn is None:
            return
        now = time.monotonic()
        if now - self._last_report < self._progress_interval_s:
            return
        self._last_report = now
        elapsed = now - self._wall_start
        rate = self._total / elapsed if elapsed > 0 else 0.0
        rt_x = (rel_ms / 1000.0) / elapsed if elapsed > 0 else 0.0
        self._progress_fn(
            f"[tx] t={rel_ms / 1000.0:6.1f}s ({rt_x:4.2f}x)  "
            f"sent={self._total:7d} frames ({rate:5.0f} fps, drop={self._dropped})  "
            f"6F0={self.counts.get(0x6F0, 0)} 6F3={self.counts.get(0x6F3, 0)} "
            f"6F7={self.counts.get(0x6F7, 0)} 551={self.counts.get(0x551, 0)} "
            f"2B4={self.counts.get(0x2B4, 0)}"
        )

    def run(self, frames: Iterable[tuple[float, int, bytes]]) -> dict[int, int]:
        with high_res_timer():
            for rel_ms, cid, payload in frames:
                if self._is_rate_decimated(cid, rel_ms):
                    continue
                if self._realtime and not self._pace_realtime(cid, rel_ms, payload):
                    continue
                self._emit(cid, rel_ms, payload)
                self._maybe_report(rel_ms)
            for scid, (srel, spay) in self._stale_latest.items():
                self._emit(scid, srel, spay)
        return self.counts


def replay_stream(  # noqa: PLR0913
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
    session = _ReplaySession(
        send_fn,
        speed=speed,
        realtime=realtime,
        per_id_min_interval_ms=per_id_min_interval_ms,
        drop_stale_ms=drop_stale_ms,
        progress_interval_s=progress_interval_s,
        progress_fn=progress_fn,
    )
    return session.run(frames)

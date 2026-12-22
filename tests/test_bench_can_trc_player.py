"""Unit tests for tools/bench_can_trc_player.py."""

from __future__ import annotations

from pathlib import Path
import struct
import time

import pytest

from tools.bench_can_trc_player import (
    MFD_RELEVANT_IDS,
    PCAN_CHANNEL_AVAILABLE,
    PCAN_CHANNEL_CONDITION,
    PCAN_CHANNEL_OCCUPIED,
    PCAN_USBBUS_BASE,
    V36_MFD_IDS,
    V36_PCAN_RATE_BUDGET_HZ,
    V2ToV3TelemetryUpconverter,
    default_pcan_library,
    detect_v2_multiplexed_6f0,
    export_trc_v11,
    iter_replay_frames,
    parse_channel_name,
    replay_stream,
)
from tools.mfd_config import (
    compile_mfd_config_toml,
    evaluate_descriptor_fixed_point,
)


def _make_v2_trc(path: Path) -> None:
    lines = [
        ";$FILEVERSION=1.1",
        ";$STARTTIME=45000.0",
        # Stock frames
        "     1)         0.0  Rx         0551  8  80 00 00 00 00 00 00 00",
        "     2)         5.0  Rx         02B4  8  09 C4 00 00 00 00 00 00",
        "     3)         6.0  Rx         0123  8  DE AD BE EF 00 00 00 00",
        # v12.12.2 multiplexed 0x6F0 pages 0..10 (final_timing=+24, load=128 (100%),
        # map_index=2 (Map 3), IAT=75 (25C), Oil=142 (92C), AFR B1=7350 (14.700))
        "     4)        10.0  Rx         06F0  8  00 00 01 00 00 18 56 00",
        "     5)        11.0  Rx         06F0  8  01 00 00 00 00 00 00 80",
        "     6)        12.0  Rx         06F0  8  02 10 00 00 00 00 00 00",
        "     7)        13.0  Rx         06F0  8  03 00 00 00 00 00 00 00",
        "     8)        14.0  Rx         06F0  8  04 00 00 FF 80 00 00 00",
        "     9)        15.0  Rx         06F0  8  05 00 00 00 00 00 00 00",
        "    10)        16.0  Rx         06F0  8  06 00 00 00 00 00 00 00",
        "    11)        17.0  Rx         06F0  8  07 00 00 00 00 00 00 00",
        "    12)        18.0  Rx         06F0  8  08 00 00 00 00 00 00 00",
        "    13)        19.0  Rx         06F0  8  09 02 00 00 00 00 02 33",
        "    14)        20.0  Rx         06F0  8  0A 01 4B 8E 00 00 00 00",
        "    15)        65.0  Rx         06F0  8  1A 02 1C B6 1C B6 00 00",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_pcan_basic_constants_match_spec() -> None:
    assert PCAN_CHANNEL_CONDITION == 0x0D
    assert PCAN_CHANNEL_AVAILABLE == 0x01
    assert PCAN_CHANNEL_OCCUPIED == 0x02


def test_parse_channel_name() -> None:
    assert parse_channel_name("PCAN_USBBUS1") == PCAN_USBBUS_BASE + 1
    assert parse_channel_name("pcan_usbbus8") == PCAN_USBBUS_BASE + 8
    assert parse_channel_name("0x51") == 0x51
    with pytest.raises(ValueError, match="Unsupported PCAN channel"):
        parse_channel_name("PCAN_USBBUS9")


def test_detect_and_upconvert_v2_drives_v36_vq_telemetry_mfdp(tmp_path: Path) -> None:
    trc = tmp_path / "sample.trc"
    _make_v2_trc(trc)

    assert detect_v2_multiplexed_6f0(trc) is True

    emitted = list(
        iter_replay_frames(
            trc,
            allowed_ids=MFD_RELEVANT_IDS,
            upconvert_v2=True,
        )
    )
    ids = {cid for _ts, cid, _payload in emitted}
    assert 0x123 not in ids
    assert {0x551, 0x2B4, 0x6F0, 0x6F3, 0x6F7}.issubset(ids)

    # Verify emitted v3 frames decode cleanly through the active custom-mfd TOML config
    compiled = compile_mfd_config_toml(Path("configs/custom-mfd.toml"))
    latest_by_id: dict[int, bytes] = {cid: payload for _rel_ms, cid, payload in emitted}

    by_ext = {d.target_ext_id: d for d in compiled.descriptors if d.target_ext_id > 0}
    # Verify decoded values from emitted v3 CAN frames:
    assert evaluate_descriptor_fixed_point(by_ext[3], latest_by_id[0x551]) == (
        True,
        88,
    )  # Coolant 88 C
    assert evaluate_descriptor_fixed_point(by_ext[4], latest_by_id[0x6F7]) == (
        True,
        92,
    )  # Oil temp 92 C
    assert evaluate_descriptor_fixed_point(by_ext[5], latest_by_id[0x6F0]) == (
        True,
        100,
    )  # Load 100%
    assert evaluate_descriptor_fixed_point(by_ext[6], latest_by_id[0x6F3]) == (
        True,
        147,
    )  # AFR B1 14.7 (x10)
    assert evaluate_descriptor_fixed_point(by_ext[7], latest_by_id[0x6F7]) == (
        True,
        25,
    )  # IAT 25 C
    assert evaluate_descriptor_fixed_point(by_ext[8], latest_by_id[0x6F0]) == (
        True,
        24,
    )  # Timing +24 deg
    assert evaluate_descriptor_fixed_point(by_ext[51], latest_by_id[0x6F3]) == (
        True,
        3,
    )  # Map 3
    assert evaluate_descriptor_fixed_point(by_ext[23], latest_by_id[0x2B4]) == (
        True,
        50,
    )  # Brake 50%


def test_upconverter_rate_limits_v3_frames() -> None:
    up = V2ToV3TelemetryUpconverter(
        period_6f0_ms=20.0, period_6f3_ms=40.0, period_6f7_ms=80.0
    )
    p0 = struct.pack(">BHBBbBB", 0x00, 0, 0, 0, 15, 95, 0)
    out1 = up.feed_v2_6f0(0.0, p0)
    assert [cid for cid, _ in out1] == [0x6F0]
    assert up.feed_v2_6f0(10.0, p0) == []
    out2 = up.feed_v2_6f0(25.0, p0)
    assert [cid for cid, _ in out2] == [0x6F0]


def test_replay_stream_non_realtime_counts() -> None:
    sent: list[tuple[int, bytes]] = []
    counts = replay_stream(
        [
            (0.0, 0x551, b"\x80" * 8),
            (10.0, 0x6F0, b"\x00" * 8),
            (20.0, 0x551, b"\x81" * 8),
        ],
        lambda cid, data: sent.append((cid, data)),
        realtime=False,
    )
    assert counts == {0x551: 2, 0x6F0: 1}
    assert len(sent) == 3


def test_default_pcan_library_by_platform() -> None:
    assert default_pcan_library("win32") == "PCANBasic.dll"
    assert default_pcan_library("darwin") == "/usr/local/lib/libPCBUSB.dylib"
    assert default_pcan_library("linux") == "libpcanbasic.so"


def test_export_trc_v11_roundtrip_is_native_v3(tmp_path: Path) -> None:
    src = tmp_path / "v2.trc"
    dst = tmp_path / "v3.trc"
    _make_v2_trc(src)
    counts = export_trc_v11(
        iter_replay_frames(src, allowed_ids=MFD_RELEVANT_IDS, upconvert_v2=True),
        dst,
    )
    assert {0x551, 0x2B4, 0x6F0, 0x6F3, 0x6F7}.issubset(counts)
    assert 0x123 not in counts
    # Re-reading exported v3 TRC must detect native v3 (not re-upconvert!)
    assert detect_v2_multiplexed_6f0(dst) is False
    reparsed = list(
        iter_replay_frames(dst, allowed_ids=MFD_RELEVANT_IDS, upconvert_v2=False)
    )
    assert len(reparsed) == sum(counts.values())


def test_upconverter_emits_all_8_v3_frames_including_maf_stft_cvtc_knock() -> None:
    up = V2ToV3TelemetryUpconverter()
    # p0: final_timing=+12, apc=100, fuel_inhibit=3, req_flow=500
    up.feed_v2_6f0(0.0, struct.pack(">BHHbBB", 0x00, 0, 500, 12, 100, 3))
    # p1: maf_b1=400 (2.0V), maf_b2=410 (2.05V), maf_total=12345 (123.45 g/s), load=96
    up.feed_v2_6f0(1.0, struct.pack(">BHHHB", 0x01, 400, 410, 12345, 96))
    # p2: bfs=2000, rl_phase=2, inj0=450 (4.50ms), inj1=460 (4.60ms)
    up.feed_v2_6f0(2.0, struct.pack(">BHBHH", 0x02, 2000, 2, 450, 460))
    # p4: knock_timing=-128, knock_surface=1, knock_cnt=3, knock_mask=0x05
    up.feed_v2_6f0(3.0, struct.pack(">BBBhBBB", 0x04, 0, 0, -128, 1, 3, 0x05))
    # p5: abs_throttle=128 (~50.2%)
    up.feed_v2_6f0(4.0, struct.pack(">BHHHB", 0x05, 0, 0, 0, 128))
    # p6: cvtc_in_b1=158 (+15 deg), cvtc_in_b2=160 (+16 deg), target_in=162, target_ex=120
    up.feed_v2_6f0(
        5.0, struct.pack(">BHBBBB B".replace(" ", ""), 0x06, 0, 158, 160, 162, 120, 0)
    )
    # p8: throttle_target=1000, cvtc_ex_b2=118
    up.feed_v2_6f0(6.0, struct.pack(">BHHHB", 0x08, 0, 1000, 0, 118))
    # p9 tag1: stft_b1=26880 (+5.0%), stft_b2=24320 (-5.0%), cvtc_duty_b1=50, b2=52
    up.feed_v2_6f0(7.0, struct.pack(">BBhhBB", 0x09, 1, 26880, 24320, 50, 52))
    # p9 tag4: knock_margin ch1=1200, ch2=1150
    up.feed_v2_6f0(8.0, struct.pack(">BBhhh", 0x09, 4, 1200, 1150, 1100))
    # p10 tag4: knock_margin ch4=980, ch6=900
    up.feed_v2_6f0(9.0, struct.pack(">BBhhh", 0x0A, 4, 980, 950, 900))
    # p10 tag1 + tag2 -> trigger fresh emission of all 8 frames after 100ms
    up.feed_v2_6f0(10.0, struct.pack(">BBBBHH", 0x0A, 1, 75, 140, 16384, 0))
    frames = dict(up.feed_v2_6f0(120.0, struct.pack(">BBHHH", 0x0A, 2, 7350, 7400, 0)))

    assert set(frames.keys()) == {
        0x6F0,
        0x6F1,
        0x6F2,
        0x6F3,
        0x6F4,
        0x6F5,
        0x6F6,
        0x6F7,
    }
    assert struct.unpack(">HHBBBB", frames[0x6F1]) == (12345, 1000, 128, 3, 3, 0x05)
    assert struct.unpack(">HHHBB", frames[0x6F2]) == (450, 460, 500, 1, 2)
    assert struct.unpack(">hhhh", frames[0x6F4]) == (1200, 1150, 980, 900)
    assert struct.unpack(">BBBBBBBB", frames[0x6F5])[:6] == (162, 158, 160, 50, 52, 120)
    assert struct.unpack(">HHhh", frames[0x6F6]) == (400, 410, 26880, 24320)


def test_v36_profile_rate_budget_and_realtime_drop_stale() -> None:
    assert V36_MFD_IDS.issubset(MFD_RELEVANT_IDS)
    assert set(V36_PCAN_RATE_BUDGET_HZ.keys()) == V36_MFD_IDS
    assert sum(V36_PCAN_RATE_BUDGET_HZ.values()) <= 140.0

    # Per-ID rate decimation: 100 Hz stream (every 10 ms) decimated to 20 Hz (min 50 ms)
    stream = [(float(i * 10), 0x6F0, bytes([i & 0xFF]) * 8) for i in range(50)]
    sent: list[tuple[int, bytes]] = []
    counts = replay_stream(
        stream,
        lambda cid, data: sent.append((cid, data)),
        realtime=False,
        per_id_min_interval_ms={0x6F0: 50.0},
    )
    assert counts == {0x6F0: 10}
    assert len(sent) == 10

    # Real-time drop-stale coalescing: slow send_fn (30 ms/call) on 200 ms burst of 20 frames
    # must stay near real-time instead of taking 600 ms, and must emit the latest payload!
    burst = [(float(i * 10), 0x280, bytes([i]) * 8) for i in range(20)]
    rt_sent: list[bytes] = []

    def slow_send(_cid: int, data: bytes) -> None:
        rt_sent.append(data)
        time.sleep(0.03)

    t0 = time.monotonic()
    replay_stream(burst, slow_send, realtime=True, drop_stale_ms=25.0)
    elapsed = time.monotonic() - t0
    assert len(rt_sent) < 12  # stale intermediate frames were dropped/coalesced
    assert rt_sent[-1] == bytes([19]) * 8  # newest payload delivered
    assert elapsed < 0.45  # stayed close to 0.2s real-time instead of 0.6s slow-mo

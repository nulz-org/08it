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
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools._bench_can_trc_player.pcan import (  # noqa: E402
    BAUD_MAP,
    DEFAULT_PCBUSB_LIB,
    PCAN_BAUD_125K,
    PCAN_BAUD_250K,
    PCAN_BAUD_500K,
    PCAN_CHANNEL_AVAILABLE,
    PCAN_CHANNEL_CONDITION,
    PCAN_CHANNEL_OCCUPIED,
    PCAN_ERROR_OK,
    PCAN_ERROR_QXMTFULL,
    PCAN_MESSAGE_EXTENDED,
    PCAN_MESSAGE_STANDARD,
    PCAN_USBBUS_BASE,
    PCAN_USBBUS_COUNT,
    PcanBus,
    PcanError,
    TPCANMsg,
    default_pcan_library,
    parse_channel_name,
)
from tools._bench_can_trc_player.replay import (  # noqa: E402
    MFD_RELEVANT_IDS,
    V36_MFD_IDS,
    V36_PCAN_RATE_BUDGET_HZ,
    detect_v2_multiplexed_6f0,
    export_trc_v11,
    iter_replay_frames,
    parse_trc_lines,
    replay_stream,
)
from tools._bench_can_trc_player.upconverter import (  # noqa: E402
    V2ToV3TelemetryUpconverter,
)

__all__ = [
    "BAUD_MAP",
    "DEFAULT_PCBUSB_LIB",
    "MFD_RELEVANT_IDS",
    "PCAN_BAUD_125K",
    "PCAN_BAUD_250K",
    "PCAN_BAUD_500K",
    "PCAN_CHANNEL_AVAILABLE",
    "PCAN_CHANNEL_CONDITION",
    "PCAN_CHANNEL_OCCUPIED",
    "PCAN_ERROR_OK",
    "PCAN_ERROR_QXMTFULL",
    "PCAN_MESSAGE_EXTENDED",
    "PCAN_MESSAGE_STANDARD",
    "PCAN_USBBUS_BASE",
    "PCAN_USBBUS_COUNT",
    "V36_MFD_IDS",
    "V36_PCAN_RATE_BUDGET_HZ",
    "PcanBus",
    "PcanError",
    "TPCANMsg",
    "V2ToV3TelemetryUpconverter",
    "build_arg_parser",
    "default_pcan_library",
    "detect_v2_multiplexed_6f0",
    "export_trc_v11",
    "iter_replay_frames",
    "main",
    "parse_channel_name",
    "parse_trc_lines",
    "replay_stream",
]


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Replay PCAN .trc captures onto V-CAN via PCANBasic (Windows/macOS/Linux)"
    )
    p.add_argument("trc_path", nargs="?", type=Path, help="Path to PCAN .trc capture")
    p.add_argument(
        "--probe", action="store_true", help="List attached PCAN-USB channels and exit"
    )
    p.add_argument(
        "--channel", default="auto", help="PCAN channel (auto or PCAN_USBBUS1..8)"
    )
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
    p.add_argument(
        "--start-sec", type=float, default=0.0, help="Start offset in capture (seconds)"
    )
    p.add_argument(
        "--duration-sec",
        type=float,
        default=None,
        help="Stop after N seconds of capture",
    )
    p.add_argument(
        "--speed",
        type=float,
        default=1.0,
        help="Playback speed multiplier (default 1.0)",
    )
    p.add_argument(
        "--loop", action="store_true", help="Loop the selected window until Ctrl-C"
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Decode and count frames without opening PCAN",
    )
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


def _run_probe(lib_path: str) -> int:
    channels = PcanBus.probe_channels(lib_path)
    if not channels:
        print("No PCAN-USB channels detected.")
        return 1
    for handle, name, cond in channels:
        status = "AVAILABLE" if (cond & PCAN_CHANNEL_AVAILABLE) else f"cond=0x{cond:x}"
        print(f"{name} (0x{handle:02x}): {status}")
    return 0


def _resolve_allowed_ids(profile: str) -> frozenset[int] | None:
    if profile == "v36":
        return V36_MFD_IDS
    if profile == "mfd":
        return MFD_RELEVANT_IDS
    return None


def _run_export(
    args: argparse.Namespace,
    *,
    allowed_ids: frozenset[int] | None,
    upconvert: bool,
) -> int:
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


def _run_dry_run(
    args: argparse.Namespace,
    *,
    allowed_ids: frozenset[int] | None,
    upconvert: bool,
) -> int:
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


def _run_live(
    args: argparse.Namespace,
    *,
    allowed_ids: frozenset[int] | None,
    upconvert: bool,
    per_id_min_iv: dict[int, float] | None,
    drop_stale_ms: float | None,
) -> int:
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

    print(
        f"Opening {ch_name} (0x{ch_handle:02x}) at {args.bitrate} bps...",
        file=sys.stderr,
    )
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


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.probe:
        return _run_probe(args.lib_path)
    if args.trc_path is None:
        print("error: trc_path is required unless --probe is passed", file=sys.stderr)
        return 2
    if not args.trc_path.is_file():
        print(f"error: TRC file not found: {args.trc_path}", file=sys.stderr)
        return 2

    upconvert = (
        detect_v2_multiplexed_6f0(args.trc_path)
        if args.upconvert_v2 == "auto"
        else args.upconvert_v2 == "on"
    )
    allowed_ids = _resolve_allowed_ids(args.profile)
    use_rate_limit = args.rate_limit == "on" or (
        args.rate_limit == "auto"
        and (args.profile == "v36" or sys.platform == "darwin")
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
        return _run_export(args, allowed_ids=allowed_ids, upconvert=upconvert)
    if args.dry_run:
        return _run_dry_run(args, allowed_ids=allowed_ids, upconvert=upconvert)
    return _run_live(
        args,
        allowed_ids=allowed_ids,
        upconvert=upconvert,
        per_id_min_iv=per_id_min_iv,
        drop_stale_ms=drop_stale_ms,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except PcanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

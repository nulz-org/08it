"""Reproducible live 08IT bench demo GIF generator (docs/assets/demo.gif).

Captures tear-free 800 x 480 Display Unit frames across the 6 showcase screens
(STREET, TRACK 20s graph, FUEL & TUNING, MONITOR 14-ch tables, ECU CONTROL,
and Acceleration Timer) over a single USB CDC cable using a temporary SH-4
RAM CAN mailbox feeder (DFED), restores the head unit state on exit, and
encodes an optimized 2-pass palette GIF via ffmpeg (with Pillow fallback).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools._bench_demo_gif.can_encoder import (  # noqa: E402
    TelemetrySample,
    encode_telemetry_frames,
)
from tools._bench_demo_gif.feeder import (  # noqa: E402
    CAN_FEEDER_MAX_SIZE,
    DEFAULT_CAN_FEEDER_ASM,
    DEFAULT_CAN_FEEDER_BIN,
    DFED_CTX_SIZE,
    DFED_MAGIC_U32,
    DFED_RECORD_SIZE,
    EXPECTED_CAN_FEEDER_SHA256,
    EXPECTED_CAN_FEEDER_SIZE,
    RamCanFeederSession,
    assemble_can_feeder,
    load_can_feeder_blob,
    pack_feeder_ctx,
    pack_feeder_records,
)
from tools._bench_demo_gif.gif_encoder import (  # noqa: E402
    collect_png_frames,
    encode_demo_gif,
)
from tools._bench_demo_gif.runner import (  # noqa: E402
    RecordConfig,
    record_demo_gif,
    resolve_scenes,
)
from tools._bench_demo_gif.scenarios import (  # noqa: E402
    BANK_STORE_SIZE,
    DEMO_PAGES,
    DEMO_SCENES,
    DEMO_TABLES_BYTES,
    SCENE_BY_NAME,
    DemoPageSpec,
    DemoSceneSpec,
    build_demo_bank_store_bytes,
    generate_scene_schedule,
)

__all__ = [
    "BANK_STORE_SIZE",
    "CAN_FEEDER_MAX_SIZE",
    "DEFAULT_CAN_FEEDER_ASM",
    "DEFAULT_CAN_FEEDER_BIN",
    "DEMO_PAGES",
    "DEMO_SCENES",
    "DEMO_TABLES_BYTES",
    "DFED_CTX_SIZE",
    "DFED_MAGIC_U32",
    "DFED_RECORD_SIZE",
    "EXPECTED_CAN_FEEDER_SHA256",
    "EXPECTED_CAN_FEEDER_SIZE",
    "SCENE_BY_NAME",
    "DemoPageSpec",
    "DemoSceneSpec",
    "RamCanFeederSession",
    "RecordConfig",
    "TelemetrySample",
    "assemble_can_feeder",
    "build_arg_parser",
    "build_demo_bank_store_bytes",
    "collect_png_frames",
    "encode_demo_gif",
    "encode_telemetry_frames",
    "generate_scene_schedule",
    "load_can_feeder_blob",
    "main",
    "pack_feeder_ctx",
    "pack_feeder_records",
    "record_demo_gif",
    "resolve_scenes",
]

DEFAULT_OUTPUT_GIF = ROOT / "docs" / "assets" / "demo.gif"
DEFAULT_FRAMES_DIR = ROOT / "work" / "demo-gif" / "frames"


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--port",
        "--device",
        dest="port",
        default=None,
        help="08IT USB CDC serial port (default: auto-detect VID 04A4 / PID 0083)",
    )
    p.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_GIF,
        help="Output GIF path (default: docs/assets/demo.gif)",
    )
    p.add_argument(
        "--frames-dir",
        type=Path,
        default=DEFAULT_FRAMES_DIR,
        help="Directory for captured PNG frames (default: work/demo-gif/frames)",
    )
    p.add_argument(
        "--from-frames",
        type=Path,
        default=None,
        help="Re-encode GIF offline from an existing PNG frames directory (no bench needed)",
    )
    p.add_argument(
        "--scenes",
        default=None,
        help=(
            "Comma-separated scene list (default: all 6: "
            + ",".join(s.name for s in DEMO_SCENES)
            + ")"
        ),
    )
    p.add_argument(
        "--fps",
        type=int,
        default=10,
        help="Playback frame rate of the output GIF (default: 10)",
    )
    p.add_argument(
        "--can-source",
        choices=("ram", "external"),
        default="ram",
        help="CAN telemetry source: 'ram' (SH-4 DFED over USB CDC) or 'external' (PCAN/CANable)",
    )
    p.add_argument(
        "--no-header-icons",
        action="store_true",
        help="Keep stock Clock and Phone Antenna hidden during capture",
    )
    p.add_argument(
        "--clock-utc",
        default="03:00",
        help="Mock GPS clock time as HH:MM UTC when header icons are enabled (default: 03:00 -> 12:00 JST)",
    )
    p.add_argument(
        "--use-current-layout",
        action="store_true",
        help="Capture the existing Bank 2 layout on the bench instead of staging the declarative 6-scene preset",
    )
    p.add_argument(
        "--assemble-feeder",
        action="store_true",
        help="Assemble patches/bench-can-feeder.s via Ghidra and exit",
    )
    return p


def _parse_hhmm(raw: str) -> tuple[int, int]:
    parts = raw.split(":")
    if len(parts) != 2:
        raise ValueError(f"Invalid HH:MM value: {raw!r}")
    hour, minute = int(parts[0]), int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"Clock time out of range: {raw!r}")
    return hour, minute


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.assemble_feeder:
        info = assemble_can_feeder()
        print(json.dumps(info, indent=2))
        return 0

    if args.from_frames is not None:
        frames = collect_png_frames(args.from_frames)
        info = encode_demo_gif(frames, args.output, fps=args.fps)
        print(json.dumps(info, indent=2))
        return 0

    scene_names = args.scenes.split(",") if args.scenes else None
    scenes = resolve_scenes(scene_names)
    hour, minute = _parse_hhmm(args.clock_utc)
    cfg = RecordConfig(
        port=args.port,
        output_gif=args.output,
        frames_dir=args.frames_dir,
        scenes=scenes,
        fps=args.fps,
        can_source=args.can_source,
        header_icons=not args.no_header_icons,
        clock_utc_hour=hour,
        clock_utc_minute=minute,
        use_current_layout=args.use_current_layout,
    )
    report = record_demo_gif(cfg)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

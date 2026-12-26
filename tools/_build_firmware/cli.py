"""CLI argument parser for tools/build_firmware.py."""

from __future__ import annotations

import argparse
from pathlib import Path


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Unified SH-4 firmware builder and blob packager for 08IT (X2J92044)."
    )
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--list",
        action="store_true",
        help="Print JSON manifest of all SH-4 modules and local build status",
    )
    mode.add_argument(
        "--assemble",
        action="store_true",
        help="Incrementally assemble missing/stale SH-4 modules via Ghidra and build MFD1",
    )
    mode.add_argument(
        "--package-blobs",
        type=Path,
        metavar="OUT_ZIP",
        help="Package compiled SH-4 blobs + MFD1 + SHA-256 MANIFEST.json into a zip",
    )
    mode.add_argument(
        "--build",
        action="store_true",
        help="Build persistent APP0001 and USB PLD update tree",
    )
    mode.add_argument(
        "--config-only",
        action="store_true",
        help="Compile standalone USB hot-reloadable /MFD/config.bin",
    )
    mode.add_argument(
        "--verify-bot-usb",
        type=Path,
        metavar="BOT_USB_DIR",
        help="Verify a cold-boot BOT USB tree or mounted FAT32 USB drive offline",
    )
    mode.add_argument(
        "--write-bot-usb",
        type=Path,
        metavar="USB_MOUNT",
        help="Stage a verified cold-boot BOT USB tree onto a FAT32 USB mount with readback verification",
    )

    p.add_argument(
        "--force",
        action="store_true",
        help="Force re-assembly of all modules even when up-to-date (with --assemble)",
    )
    p.add_argument(
        "--include-carplay",
        action="store_true",
        help="Include optional CP08 CarPlay streamer module in --list / --assemble / --package-blobs",
    )
    p.add_argument(
        "--app",
        type=Path,
        help="Path to stock X2J92044 APP.BIN (required for --build; optional bootstrap for --assemble)",
    )
    p.add_argument(
        "--synthetic-project",
        action="store_true",
        help="Bootstrap a standalone synthetic SuperH4:LE:32:default Ghidra project for --assemble without APP.BIN",
    )
    p.add_argument(
        "--blobs-dir",
        type=Path,
        help="Directory or .zip containing prebuilt SH-4 blobs (+ optional MANIFEST.json)",
    )
    p.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to declarative MFD TOML config (default: configs/custom-mfd.toml)",
    )
    p.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output directory for --build (default: work/out) or output file for --config-only",
    )
    p.add_argument(
        "--no-en",
        action="store_true",
        help="Use Option A Compact localization instead of Full EN overlay",
    )
    p.add_argument(
        "--no-mfd-gate-patch",
        action="store_true",
        help="Keep stock VehicleType == 0x5245 MFD startup gates unpatched",
    )
    p.add_argument(
        "--bot-usb",
        action="store_true",
        help="Also emit cold-boot BOT FAT32 USB install and stock rollback trees (with --build)",
    )
    p.add_argument(
        "--bot-usb-tree",
        type=Path,
        default=None,
        help="Source cold-boot BOT USB tree for --write-bot-usb (default: work/out/bot-usb-install)",
    )
    p.add_argument(
        "--family",
        default=None,
        help="Expected 3-character firmware family (e.g. X2J) for --verify-bot-usb / --write-bot-usb",
    )
    p.add_argument(
        "--volume",
        action="store_true",
        help="Treat --verify-bot-usb target as a mounted FAT32 volume (tolerate OS metadata and non-family dirs such as /MFD)",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate without writing files (with --write-bot-usb)",
    )
    p.add_argument(
        "--verify-qemu",
        action="store_true",
        help="Run full QEMU SH7751R verification after --build",
    )
    p.add_argument(
        "--qemu",
        default="qemu-system-sh4",
        help="QEMU SH-4 executable path (with --verify-qemu)",
    )
    return p

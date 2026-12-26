"""Argument parser definition for tools/install.py."""

from __future__ import annotations

import argparse
from pathlib import Path


def build_arg_parser(
    *,
    default_backup_dir: Path,
    default_out_dir: Path,
) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "One-command 08IT firmware installer over USB CDC-ACM "
            "(auto-detect -> backup -> validate -> build -> delta flash -> reboot)."
        )
    )
    p.add_argument(
        "--port",
        default=None,
        help="Serial port (default: auto-detect VID:PID 04A4:0083)",
    )
    p.add_argument(
        "--app",
        type=Path,
        default=None,
        help=(
            "Path to local stock APP.BIN "
            "(if omitted, probes & dumps live unit backup over USB CDC)"
        ),
    )
    p.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to declarative MFD TOML config (default: configs/custom-mfd.toml)",
    )
    p.add_argument(
        "--blobs-dir",
        type=Path,
        default=None,
        help=(
            "Directory or .zip of prebuilt SH-4 blobs "
            "(allows install without Ghidra/JDK)"
        ),
    )
    p.add_argument(
        "--backup-dir",
        type=Path,
        default=default_backup_dir,
        help=f"Directory for read-only APP.BIN backups (default: {default_backup_dir})",
    )
    p.add_argument(
        "--out-dir",
        type=Path,
        default=default_out_dir,
        help=f"Directory for built APP0001 and USB update tree (default: {default_out_dir})",
    )
    p.add_argument(
        "--backup-only",
        action="store_true",
        help="Only dump/verify the live APP.BIN backup and exit without building or flashing",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Backup/validate and build APP0001 without flashing the head unit",
    )
    p.add_argument(
        "--stage-only",
        action="store_true",
        help="Stage and verify APP.TMP on HDD1 without promoting to APP.BIN",
    )
    p.add_argument(
        "--no-reboot",
        action="store_true",
        help="Skip automatic normal reboot after flashing",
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
        "--yes",
        "-y",
        action="store_true",
        help="Skip interactive confirmation prompt before flashing",
    )
    return p

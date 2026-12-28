"""Image classification, backup receipt, and prompt formatting helpers for install."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import shutil
import stat
import struct
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

from tools.app_mfd_persistent_bundle import (
    APP_RUNTIME_BASE,
    EMBEDDED_CODE_VA,
    EMBEDDED_MFD1_VA,
    STAGE0_WORKER_ENTRY,
    WORKER_HOOK_LITERAL_VA,
)
from tools.app_mfd_stage1 import TARGET_APP_SHA256
from tools.app_update_path import trailing_checksum_observation
from tools.bench_serial_flash import (
    DEFAULT_STOCK_BASE,
    EXPECTED_APP_SIZE,
    crc32_u32,
    hex32,
    sha256_bytes,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BACKUP_DIR = ROOT / "work" / "backups"
DEFAULT_OUT_DIR = ROOT / "work" / "out"


class InstallError(RuntimeError):
    """Raised when installation cannot safely proceed."""

    def __init__(self, message: str, *, exit_code: int = 1) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def classify_app_image(app_bytes: bytes) -> dict[str, Any]:
    """Identify an APP.BIN image as stock X2J92044, already-patched Layer 2, or unrecognized."""
    size = len(app_bytes)
    sha = sha256_bytes(app_bytes)
    crc = crc32_u32(app_bytes)
    family = (
        app_bytes[0x110:0x113].decode("ascii", errors="replace")
        if size >= 0x113
        else ""
    )
    ver_text = (
        app_bytes[0x160:0x170].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if size >= 0x170
        else ""
    )
    chk_valid = False
    if size >= 8 and size % 4 == 0:
        try:
            chk = trailing_checksum_observation(app_bytes)
            chk_valid = bool(chk["valid_as_complete_descriptor_region"])
        except (ValueError, TypeError, KeyError, struct.error):
            chk_valid = False

    if sha == TARGET_APP_SHA256:
        status = "stock_x2j92044"
    else:
        patched = False
        if size == EXPECTED_APP_SIZE and family == "X2J":
            mfd1_off = EMBEDDED_MFD1_VA - APP_RUNTIME_BASE
            worker_off = WORKER_HOOK_LITERAL_VA - APP_RUNTIME_BASE
            has_mfd1 = app_bytes[mfd1_off : mfd1_off + 4] == b"MFD1"
            worker_lit = struct.unpack_from("<I", app_bytes, worker_off)[0]
            if has_mfd1 or worker_lit in (EMBEDDED_CODE_VA, STAGE0_WORKER_ENTRY):
                patched = True
        status = "already_patched_x2j92044" if patched else "unrecognized"

    return {
        "status": status,
        "size_bytes": size,
        "sha256": sha,
        "crc32": hex32(crc),
        "pld_family": family,
        "pld_version": ver_text,
        "trailing_checksum_valid": chk_valid,
    }


def make_readonly(path: Path) -> None:
    with contextlib.suppress(OSError):
        if os.name == "nt":
            path.chmod(stat.S_IREAD)
        else:
            path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


def write_backup_receipt(
    backup_path: Path,
    info: dict[str, Any],
    *,
    source_port: str | None = None,
) -> Path:
    """Write a JSON SHA-256 receipt alongside a saved APP.BIN backup."""
    receipt_path = backup_path.with_name(backup_path.name + ".sha256.json")
    receipt = {
        "filename": backup_path.name,
        "path": str(backup_path),
        "size_bytes": info["size_bytes"],
        "crc32": info["crc32"],
        "sha256": info["sha256"],
        "pld_family": info["pld_family"],
        "pld_version": info["pld_version"],
        "trailing_checksum_valid": info["trailing_checksum_valid"],
        "classification": info["status"],
        "source_port": source_port,
        "saved_at_utc": datetime.now(UTC).isoformat(),
    }
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt_path


def find_local_stock_backup(backup_dir: Path, *, root: Path = ROOT) -> Path | None:
    """Search backup_dir and DEFAULT_STOCK_BASE for a verified stock X2J92044 image."""
    candidates: list[Path] = []
    if backup_dir.is_dir():
        candidates.extend(sorted(backup_dir.glob("*.bin")))
    candidates.append(root / "work" / "hdd1-root" / "X2J" / "APP" / "APP.BIN")
    candidates.append(DEFAULT_STOCK_BASE)

    seen: set[Path] = set()
    for path in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        if resolved.stat().st_size != EXPECTED_APP_SIZE:
            continue
        if sha256_bytes(resolved.read_bytes()) == TARGET_APP_SHA256:
            return resolved
    return None


def default_confirm(prompt_text: str) -> bool:
    try:
        answer = input(prompt_text).strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def format_unrecognized_guidance(
    info: dict[str, Any],
    backup_path: Path | None,
) -> str:
    target_ref = str(backup_path) if backup_path is not None else "<path/to/APP.BIN>"
    backup_note = (
        f"Your read-only backup was preserved intact at: {backup_path}\n"
        if backup_path is not None
        else ""
    )
    return (
        "Unrecognized firmware image; refusing to patch or flash.\n"
        f"  Detected: family={info['pld_family']!r}, version={info['pld_version']!r}, "
        f"size={info['size_bytes']:,} B, CRC-32={info['crc32']}, "
        f"SHA-256={info['sha256']}\n"
        f"  Supported full Layer 2 + EN stock target: X2J92044 "
        f"(SHA-256 {TARGET_APP_SHA256[:16]}...)\n"
        f"{backup_note}"
        "Next step: inspect and port offsets for this firmware revision using:\n"
        f"  uv run python tools/resolve_target.py --input {target_ref}"
    )


@dataclass(frozen=True)
class InstallContext:
    port: str | None
    app_path: Path | None
    config_path: Path
    blobs_dir: Path | None
    backup_dir: Path
    out_dir: Path
    backup_only: bool
    dry_run: bool
    stage_only: bool
    no_reboot: bool
    no_en: bool
    no_mfd_gate_patch: bool
    yes: bool
    log: Callable[[str], None]
    confirm: Callable[[str], bool]
    root: Path


@dataclass(frozen=True)
class BackupState:
    port: str
    backup_path: Path
    receipt_path: Path
    reused: bool
    info: dict[str, Any]

    def result(
        self,
        action: str,
        *,
        build_summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action": action,
            "port": self.port,
            "backup_path": str(self.backup_path),
            "receipt_path": str(self.receipt_path),
            "backup_reused": self.reused,
            "firmware": self.info,
            "flashed": False,
            "rebooted": False,
        }
        if build_summary is not None:
            payload["build"] = build_summary
        return payload


@dataclass(frozen=True)
class FlashPromptSpec:
    resolved_port: str
    target_path: Path
    target_size: int
    build_summary: dict[str, Any]
    stage_only: bool
    no_reboot: bool
    backup_path: Path | None = None


def format_flash_prompt(spec: FlashPromptSpec) -> str:
    mode_desc = (
        "stage-only (APP.TMP)" if spec.stage_only else "commit APP.BIN + APP.BAK"
    )
    reboot_desc = "no" if (spec.no_reboot or spec.stage_only) else "yes (normal reboot)"
    backup_line = (
        f"  Backup:  {spec.backup_path}\n" if spec.backup_path is not None else ""
    )
    return (
        f"\nReady to flash 08IT on {spec.resolved_port}:\n"
        f"{backup_line}"
        f"  Image:   {spec.target_path} ({spec.target_size:,} B)\n"
        f"  CRC-32:  {spec.build_summary['crc32']}\n"
        f"  SHA-256: {spec.build_summary['sha256']}\n"
        f"  Mode:    {mode_desc}\n"
        f"  Reboot:  {reboot_desc}\n"
        "Proceed with flashing? [y/N]: "
    )


def cache_last_flashed(target_path: Path, cache_path: Path) -> None:
    with contextlib.suppress(OSError):
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target_path, cache_path)

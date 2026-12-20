#!/usr/bin/env python3
"""Cross-platform one-command 08IT firmware installer over USB CDC-ACM.

Works on Windows, macOS, and Linux. After connecting USB to the 08IT unit and
entering the debug console (`PUSHAUDIO x3 -> MAP x3 -> PUSHAUDIO x3`), runs:
  1. Auto-detects the 08IT USB CDC serial port (VID:PID 04A4:0083, or --port).
  2. Stages SFL1 into RAM, probes /dev1/X2J/APP/APP.BIN, and streams a
     read-only backup + SHA-256 receipt to work/backups/APP_<crc32>.bin
     (reusing an existing CRC-verified backup when present).
  3. Validates the source APP.BIN identity (stock X2J92044, already patched
     Layer 2, or unrecognized firmware with guidance to tools/resolve_target.py).
  4. Builds patched APP0001 via tools/build_firmware.py using --blobs-dir,
     existing work/ blobs, or automatic Ghidra assembly if installed.
  5. Requests confirmation (unless --yes / --dry-run / --backup-only), flashes
     via delta execute_flash_session(), and triggers a clean normal reboot
     (`0x082bdd5c(0)` + `0x082be0e4()`) unless --no-reboot or --stage-only.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import sys
import time
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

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
    DEFAULT_LAST_FLASHED_CACHE,
    DEFAULT_STOCK_BASE,
    EXPECTED_APP_SIZE,
    PROBE_TARGET_BIN,
    SRAM_SET_REBOOT_MODE_VA,
    SYS_REBOOT_VA,
    SerialFlashError,
    _call_u32,
    crc32_u32,
    dump_base_app,
    execute_flash_session,
    exit_and_free_sfl1,
    hex32,
    load_miniloader_blob,
    load_serial_flasher_blob,
    sha256_bytes,
    stage_and_enter_sfl1,
)
from tools.build_firmware import (
    BUILD_REQUIRED_IDS,
    FLASHER_REQUIRED_IDS,
    BuildError,
    assemble_all,
    build_firmware,
    check_ghidra_available,
    resolve_default_config_toml,
    resolved_blobs_context,
)
from tools.serial_transport import (
    ByteTransport,
    SerialTransportError,
    find_default_08it_device,
    open_serial_transport,
)

DEFAULT_BACKUP_DIR = ROOT / "work" / "backups"
DEFAULT_OUT_DIR = ROOT / "work" / "out"


class InstallError(RuntimeError):
    """Raised when installation cannot safely proceed."""

    def __init__(self, message: str, *, exit_code: int = 1) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def trigger_normal_reboot(transport: ByteTransport) -> None:
    """Clear SRAM boot mode (0) and invoke stock SYS_Reboot (never usbrb 0)."""
    _call_u32(transport, SRAM_SET_REBOOT_MODE_VA, 0)
    transport.write(f"call {hex32(SYS_REBOOT_VA)}\r".encode("ascii"))
    time.sleep(0.2)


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
        except Exception:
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


def _make_readonly(path: Path) -> None:
    try:
        if os.name == "nt":
            os.chmod(path, stat.S_IREAD)
        else:
            os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    except OSError:
        pass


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
        "saved_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt_path


def _find_local_stock_backup(backup_dir: Path, *, root: Path = ROOT) -> Path | None:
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


def _ensure_required_blobs(
    required_ids: tuple[str, ...],
    *,
    blobs_dir: Path | None,
    app_path: Path | None,
    log: Callable[[str], None],
    root: Path = ROOT,
) -> None:
    """Ensure required compiled SH-4 blobs exist, auto-assembling via Ghidra if possible."""
    try:
        with resolved_blobs_context(blobs_dir, root=root) as blobs:
            missing = blobs.missing_ids(required_ids)
    except BuildError as exc:
        raise InstallError(str(exc)) from exc

    if not missing:
        return

    if blobs_dir is not None:
        raise InstallError(
            f"Blobs source {blobs_dir} is missing required blobs: {', '.join(missing)}."
        )

    ghidra_ok, ghidra_detail = check_ghidra_available(root)
    if ghidra_ok:
        log(f"[blobs] Missing {', '.join(missing)}; auto-assembling via Ghidra ({ghidra_detail})...")
        try:
            assemble_all(app_path=app_path, root=root)
        except BuildError as exc:
            raise InstallError(f"Auto-assembly failed: {exc}") from exc
        return

    raise InstallError(
        "Missing prebuilt SH-4 blobs and Ghidra is not installed. "
        "Download the prebuilt blobs zip from Releases and re-run with "
        "`--blobs-dir <blobs.zip>`, or install Ghidra 12.1.4 + JDK 21 and run "
        "`uv run python tools/build_firmware.py --assemble --app <APP.BIN>`."
    )


def _load_flasher_blobs(
    *,
    blobs_dir: Path | None,
    app_path: Path | None,
    log: Callable[[str], None],
    root: Path = ROOT,
) -> tuple[bytes, bytes]:
    _ensure_required_blobs(
        FLASHER_REQUIRED_IDS,
        blobs_dir=blobs_dir,
        app_path=app_path,
        log=log,
        root=root,
    )
    with resolved_blobs_context(blobs_dir, root=root) as blobs:
        stager = load_serial_flasher_blob(
            blobs.path_for("serial_flasher"), auto_assemble=False
        )
        miniloader = load_miniloader_blob(
            blobs.path_for("serial_miniloader"), auto_assemble=False
        )
    return stager, miniloader


def _default_confirm(prompt_text: str) -> bool:
    try:
        answer = input(prompt_text).strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def _format_unrecognized_guidance(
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


def _dump_or_reuse_backup(
    client: Any,
    backup_dir: Path,
    *,
    port: str,
    log: Callable[[str], None],
) -> tuple[Path, Path, bytes, dict[str, Any], bool]:
    """Probe live APP.BIN and reuse or stream a read-only backup + SHA-256 receipt."""
    live_size, live_crc = client.probe(PROBE_TARGET_BIN)
    log(
        f"[probe] Live /dev1/X2J/APP/APP.BIN: {live_size:,} B, CRC-32 {hex32(live_crc)}"
    )
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_path = backup_dir / f"APP_{live_crc:08x}.bin"

    reused = False
    if (
        backup_path.is_file()
        and backup_path.stat().st_size == live_size
        and crc32_u32(backup_path.read_bytes()) == live_crc
    ):
        log(f"[backup] Reusing CRC-verified cached backup: {backup_path}")
        app_bytes = backup_path.read_bytes()
        reused = True
    else:
        log(f"[backup] Streaming live APP.BIN -> {backup_path} (read-only backup)...")
        last_pct = -1

        def _prog(done: int, total: int) -> None:
            nonlocal last_pct
            pct = (done * 100) // max(1, total)
            if pct >= last_pct + 5 or done == total:
                last_pct = pct
                log(f"  [dump] {pct:3d}% ({done:,} / {total:,} B)")

        dump_base_app(client, backup_path, progress_cb=_prog)
        _make_readonly(backup_path)
        app_bytes = backup_path.read_bytes()

    info = classify_app_image(app_bytes)
    receipt_path = write_backup_receipt(backup_path, info, source_port=port)
    log(
        f"[backup] Saved read-only backup & receipt: {backup_path} "
        f"(SHA-256 {info['sha256'][:16]}...)"
    )
    return backup_path, receipt_path, app_bytes, info, reused


def _resolve_build_source(
    info: dict[str, Any],
    source_path: Path,
    *,
    backup_dir: Path,
    log: Callable[[str], None],
    root: Path = ROOT,
) -> Path | None:
    """Validate firmware identity and return stock X2J92044 path for building (or None if already patched without stock backup)."""
    status = info["status"]
    if status == "stock_x2j92044":
        log(f"[verify] Verified stock X2J92044 APP.BIN ({info['sha256'][:16]}...).")
        return source_path
    if status == "already_patched_x2j92044":
        stock_backup = _find_local_stock_backup(backup_dir, root=root)
        if stock_backup is not None:
            log(
                f"[verify] Live image is already patched (X2J92044 Layer 2); "
                f"rebuilding from verified stock backup {stock_backup}."
            )
            return stock_backup
        log(
            "[verify] Unit is already running a patched X2J92044 Layer 2 image, "
            "and no original stock X2J92044 backup was found locally. "
            "Pass `--app path/to/stock_APP.BIN` to rebuild and re-flash."
        )
        return None
    raise InstallError(_format_unrecognized_guidance(info, source_path), exit_code=2)


def run_installer(
    *,
    port: str | None = None,
    app_path: Path | None = None,
    config_path: Path | None = None,
    blobs_dir: Path | None = None,
    backup_dir: Path = DEFAULT_BACKUP_DIR,
    out_dir: Path = DEFAULT_OUT_DIR,
    backup_only: bool = False,
    dry_run: bool = False,
    stage_only: bool = False,
    no_reboot: bool = False,
    no_en: bool = False,
    yes: bool = False,
    log: Callable[[str], None] = print,
    confirm_fn: Callable[[str], bool] | None = None,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Execute the end-to-end backup, validate, build, flash, and reboot workflow."""
    confirm = confirm_fn if confirm_fn is not None else _default_confirm
    cfg_path = config_path if config_path is not None else resolve_default_config_toml(root)

    # Path 1: Offline dry-run when --app is supplied explicitly (no USB hardware needed)
    if app_path is not None and dry_run and not backup_only:
        if not app_path.is_file():
            raise InstallError(f"Source APP.BIN not found: {app_path}")
        app_bytes = app_path.read_bytes()
        info = classify_app_image(app_bytes)
        build_source = _resolve_build_source(
            info, app_path, backup_dir=backup_dir, log=log, root=root
        )
        if build_source is None:
            return {
                "action": "already_patched",
                "firmware": info,
                "flashed": False,
                "rebooted": False,
            }
        _ensure_required_blobs(
            (*BUILD_REQUIRED_IDS, "mfd1"),
            blobs_dir=blobs_dir,
            app_path=build_source,
            log=log,
            root=root,
        )
        build_summary = build_firmware(
            app_path=build_source,
            config_path=cfg_path,
            output_dir=out_dir,
            blobs_dir=blobs_dir,
            full_en=not no_en,
            root=root,
        )
        log(
            f"[dry-run] Built {build_summary['output_app']} "
            f"({build_summary['size_bytes']:,} B, CRC-32 {build_summary['crc32']}); "
            "skipping flash."
        )
        return {
            "action": "dry_run",
            "firmware": info,
            "build": build_summary,
            "flashed": False,
            "rebooted": False,
        }

    # Path 2: Explicit --app + live flashing (validate and build BEFORE touching head unit)
    if app_path is not None and not backup_only:
        if not app_path.is_file():
            raise InstallError(f"Source APP.BIN not found: {app_path}")
        app_bytes = app_path.read_bytes()
        info = classify_app_image(app_bytes)
        build_source = _resolve_build_source(
            info, app_path, backup_dir=backup_dir, log=log, root=root
        )
        if build_source is None:
            return {
                "action": "already_patched",
                "firmware": info,
                "flashed": False,
                "rebooted": False,
            }
        _ensure_required_blobs(
            (*BUILD_REQUIRED_IDS, "mfd1", *FLASHER_REQUIRED_IDS),
            blobs_dir=blobs_dir,
            app_path=build_source,
            log=log,
            root=root,
        )
        build_summary = build_firmware(
            app_path=build_source,
            config_path=cfg_path,
            output_dir=out_dir,
            blobs_dir=blobs_dir,
            full_en=not no_en,
            root=root,
        )
        target_path = Path(build_summary["output_app"])
        target_bytes = target_path.read_bytes()

        resolved_port = port or find_default_08it_device(InstallError)
        if not yes:
            mode_desc = "stage-only (APP.TMP)" if stage_only else "commit APP.BIN + APP.BAK"
            reboot_desc = "no" if (no_reboot or stage_only) else "yes (normal reboot)"
            prompt = (
                f"\nReady to flash 08IT on {resolved_port}:\n"
                f"  Image:   {target_path} ({len(target_bytes):,} B)\n"
                f"  CRC-32:  {build_summary['crc32']}\n"
                f"  SHA-256: {build_summary['sha256']}\n"
                f"  Mode:    {mode_desc}\n"
                f"  Reboot:  {reboot_desc}\n"
                "Proceed with flashing? [y/N]: "
            )
            if not confirm(prompt):
                log("[abort] Flashing cancelled by user.")
                return {
                    "action": "aborted_by_user",
                    "port": resolved_port,
                    "firmware": info,
                    "build": build_summary,
                    "flashed": False,
                    "rebooted": False,
                }

        stager_blob, miniloader_blob = _load_flasher_blobs(
            blobs_dir=blobs_dir, app_path=build_source, log=log, root=root
        )
        log(f"[open] Connecting to 08IT USB CDC on {resolved_port}...")
        transport = open_serial_transport(resolved_port, error_cls=InstallError)
        rebooted = False
        try:
            alloc_va, client, _ready = stage_and_enter_sfl1(
                transport, stager_blob, miniloader_blob=miniloader_blob
            )
            promoted_for_reboot = False
            try:
                flash_report = execute_flash_session(
                    client,
                    target_bytes,
                    base_candidates=[
                        app_path,
                        build_source,
                        DEFAULT_LAST_FLASHED_CACHE,
                        DEFAULT_STOCK_BASE,
                    ],
                    stage_only=stage_only,
                    log=log,
                )
                promoted_for_reboot = bool(flash_report.get("promoted") and not no_reboot)
            finally:
                rc = exit_and_free_sfl1(
                    transport, client, alloc_va, keep_ui=promoted_for_reboot
                )
                log(f"[exit] SFL1 exited cleanly (rc={rc}), stager RAM freed.")

            if flash_report.get("promoted"):
                try:
                    DEFAULT_LAST_FLASHED_CACHE.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(target_path, DEFAULT_LAST_FLASHED_CACHE)
                except OSError:
                    pass
                if not no_reboot:
                    log("[reboot] Clearing SRAM boot mode (0) and triggering clean normal reboot...")
                    trigger_normal_reboot(transport)
                    rebooted = True
        finally:
            transport.close()

        return {
            "action": flash_report["action"],
            "port": resolved_port,
            "firmware": info,
            "build": build_summary,
            "flash": flash_report,
            "flashed": bool(flash_report.get("promoted")),
            "rebooted": rebooted,
        }

    # Path 3: Live USB CDC auto-probe -> read-only backup -> validate -> build -> flash
    resolved_port = port or find_default_08it_device(InstallError)
    stager_blob, miniloader_blob = _load_flasher_blobs(
        blobs_dir=blobs_dir, app_path=app_path, log=log, root=root
    )
    log(f"[open] Connecting to 08IT USB CDC on {resolved_port}...")
    transport = open_serial_transport(resolved_port, error_cls=InstallError)
    sfl1_active = False
    alloc_va = 0
    client: Any = None
    rebooted = False
    try:
        alloc_va, client, _ready = stage_and_enter_sfl1(
            transport, stager_blob, miniloader_blob=miniloader_blob
        )
        sfl1_active = True

        backup_path, receipt_path, _live_bytes, info, reused = _dump_or_reuse_backup(
            client, backup_dir, port=resolved_port, log=log
        )

        if backup_only:
            return {
                "action": "backup_only",
                "port": resolved_port,
                "backup_path": str(backup_path),
                "receipt_path": str(receipt_path),
                "backup_reused": reused,
                "firmware": info,
                "flashed": False,
                "rebooted": False,
            }

        build_source = _resolve_build_source(
            info, backup_path, backup_dir=backup_dir, log=log, root=root
        )
        if build_source is None:
            return {
                "action": "already_patched",
                "port": resolved_port,
                "backup_path": str(backup_path),
                "receipt_path": str(receipt_path),
                "backup_reused": reused,
                "firmware": info,
                "flashed": False,
                "rebooted": False,
            }

        _ensure_required_blobs(
            (*BUILD_REQUIRED_IDS, "mfd1"),
            blobs_dir=blobs_dir,
            app_path=build_source,
            log=log,
            root=root,
        )
        build_summary = build_firmware(
            app_path=build_source,
            config_path=cfg_path,
            output_dir=out_dir,
            blobs_dir=blobs_dir,
            full_en=not no_en,
            root=root,
        )
        target_path = Path(build_summary["output_app"])
        target_bytes = target_path.read_bytes()

        if dry_run:
            log(
                f"[dry-run] Built {target_path} ({len(target_bytes):,} B, "
                f"CRC-32 {build_summary['crc32']}); skipping flash."
            )
            return {
                "action": "dry_run",
                "port": resolved_port,
                "backup_path": str(backup_path),
                "receipt_path": str(receipt_path),
                "backup_reused": reused,
                "firmware": info,
                "build": build_summary,
                "flashed": False,
                "rebooted": False,
            }

        if not yes:
            mode_desc = "stage-only (APP.TMP)" if stage_only else "commit APP.BIN + APP.BAK"
            reboot_desc = "no" if (no_reboot or stage_only) else "yes (normal reboot)"
            prompt = (
                f"\nReady to flash 08IT on {resolved_port}:\n"
                f"  Backup:  {backup_path}\n"
                f"  Image:   {target_path} ({len(target_bytes):,} B)\n"
                f"  CRC-32:  {build_summary['crc32']}\n"
                f"  SHA-256: {build_summary['sha256']}\n"
                f"  Mode:    {mode_desc}\n"
                f"  Reboot:  {reboot_desc}\n"
                "Proceed with flashing? [y/N]: "
            )
            if not confirm(prompt):
                log("[abort] Flashing cancelled by user.")
                return {
                    "action": "aborted_by_user",
                    "port": resolved_port,
                    "backup_path": str(backup_path),
                    "receipt_path": str(receipt_path),
                    "backup_reused": reused,
                    "firmware": info,
                    "build": build_summary,
                    "flashed": False,
                    "rebooted": False,
                }

        flash_report = execute_flash_session(
            client,
            target_bytes,
            base_candidates=[
                backup_path,
                build_source,
                DEFAULT_LAST_FLASHED_CACHE,
                DEFAULT_STOCK_BASE,
            ],
            stage_only=stage_only,
            log=log,
        )

        promoted_for_reboot = bool(flash_report.get("promoted") and not no_reboot)
        rc = exit_and_free_sfl1(
            transport, client, alloc_va, keep_ui=promoted_for_reboot
        )
        sfl1_active = False
        log(f"[exit] SFL1 exited cleanly (rc={rc}), stager RAM freed.")

        if flash_report.get("promoted"):
            try:
                DEFAULT_LAST_FLASHED_CACHE.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target_path, DEFAULT_LAST_FLASHED_CACHE)
            except OSError:
                pass
            if not no_reboot:
                log("[reboot] Clearing SRAM boot mode (0) and triggering clean normal reboot...")
                trigger_normal_reboot(transport)
                rebooted = True

        return {
            "action": flash_report["action"],
            "port": resolved_port,
            "backup_path": str(backup_path),
            "receipt_path": str(receipt_path),
            "backup_reused": reused,
            "firmware": info,
            "build": build_summary,
            "flash": flash_report,
            "flashed": bool(flash_report.get("promoted")),
            "rebooted": rebooted,
        }
    finally:
        if sfl1_active and client is not None:
            try:
                rc = exit_and_free_sfl1(transport, client, alloc_va)
                log(f"[exit] SFL1 exited cleanly (rc={rc}), stager RAM freed.")
            except Exception:
                pass
        transport.close()


def build_arg_parser() -> argparse.ArgumentParser:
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
        help="Path to local stock APP.BIN (if omitted, probes & dumps live unit backup over USB CDC)",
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
        help="Directory or .zip of prebuilt SH-4 blobs (allows install without Ghidra/JDK)",
    )
    p.add_argument(
        "--backup-dir",
        type=Path,
        default=DEFAULT_BACKUP_DIR,
        help=f"Directory for read-only APP.BIN backups (default: {DEFAULT_BACKUP_DIR})",
    )
    p.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help=f"Directory for built APP0001 and USB update tree (default: {DEFAULT_OUT_DIR})",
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
        "--yes",
        "-y",
        action="store_true",
        help="Skip interactive confirmation prompt before flashing",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        report = run_installer(
            port=args.port,
            app_path=args.app,
            config_path=args.config,
            blobs_dir=args.blobs_dir,
            backup_dir=args.backup_dir,
            out_dir=args.out_dir,
            backup_only=args.backup_only,
            dry_run=args.dry_run,
            stage_only=args.stage_only,
            no_reboot=args.no_reboot,
            no_en=args.no_en,
            yes=args.yes,
        )
    except (InstallError, SerialFlashError, SerialTransportError, BuildError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return getattr(exc, "exit_code", 1)

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

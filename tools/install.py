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

import contextlib
import json
from pathlib import Path
import sys
import time
from typing import TYPE_CHECKING, Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools._bench_dump.discovery import (  # noqa: E402
    LiveAppHeader,
    UniversalDumpError,
    discover_target_primitives,
    read_live_app_header,
)
from tools._bench_dump.session import (  # noqa: E402
    exit_and_free_urd1,
    load_universal_dumper_blob,
    load_universal_miniloader_blob,
    stage_and_enter_urd1,
    urd1_session,
)
from tools._install.cli import build_arg_parser as _build_arg_parser  # noqa: E402
from tools._install.helpers import (  # noqa: E402
    DEFAULT_BACKUP_DIR,
    DEFAULT_OUT_DIR,
    BackupState,
    FlashPromptSpec,
    InstallContext,
    InstallError,
    cache_last_flashed,
    classify_app_image,
    default_confirm,
    format_flash_prompt,
    write_backup_receipt,
)
from tools._install.helpers import (  # noqa: E402
    find_local_stock_backup as _find_local_stock_backup,
)
from tools._install.helpers import (  # noqa: E402
    format_unrecognized_guidance as _format_unrecognized_guidance,
)
from tools._install.helpers import (  # noqa: E402
    make_readonly as _make_readonly,
)
from tools.app_console_serial_adapter import ConsoleResponseSessionError  # noqa: E402
from tools.bench_serial_flash import (  # noqa: E402
    DEFAULT_LAST_FLASHED_CACHE,
    DEFAULT_STOCK_BASE,
    PROBE_TARGET_BIN,
    SRAM_SET_REBOOT_MODE_VA,
    SYS_REBOOT_VA,
    SerialFlashError,
    Sfl1Client,
    _call_u32,
    crc32_u32,
    dump_base_app,
    execute_flash_session,
    exit_and_free_sfl1,
    hex32,
    load_miniloader_blob,
    load_serial_flasher_blob,
    stage_and_enter_sfl1,
)
from tools.build_firmware import (  # noqa: E402
    BUILD_REQUIRED_IDS,
    DUMPER_REQUIRED_IDS,
    FLASHER_REQUIRED_IDS,
    BuildError,
    assemble_all,
    build_firmware,
    check_ghidra_available,
    resolve_default_config_toml,
    resolved_blobs_context,
)
from tools.serial_transport import (  # noqa: E402
    ByteTransport,
    SerialTransportError,
    find_default_08it_device,
    open_serial_transport,
)

if TYPE_CHECKING:
    import argparse
    from collections.abc import Callable

__all__ = [
    "DEFAULT_BACKUP_DIR",
    "DEFAULT_LAST_FLASHED_CACHE",
    "DEFAULT_OUT_DIR",
    "DEFAULT_STOCK_BASE",
    "ROOT",
    "InstallError",
    "build_arg_parser",
    "build_firmware",
    "check_ghidra_available",
    "classify_app_image",
    "discover_target_primitives",
    "dump_base_app",
    "execute_flash_session",
    "exit_and_free_sfl1",
    "exit_and_free_urd1",
    "find_default_08it_device",
    "main",
    "open_serial_transport",
    "read_live_app_header",
    "run_installer",
    "stage_and_enter_sfl1",
    "stage_and_enter_urd1",
    "trigger_normal_reboot",
    "write_backup_receipt",
]


def trigger_normal_reboot(transport: ByteTransport) -> None:
    """Clear SRAM boot mode (0) and invoke stock SYS_Reboot (never usbrb 0)."""
    _call_u32(transport, SRAM_SET_REBOOT_MODE_VA, 0)
    transport.write(f"call {hex32(SYS_REBOOT_VA)}\r".encode("ascii"))
    time.sleep(0.2)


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
        log(
            f"[blobs] Missing {', '.join(missing)}; auto-assembling via Ghidra ({ghidra_detail})..."
        )
        try:
            assemble_all(
                app_path=app_path,
                module_ids=required_ids,
                synthetic_project=(app_path is None),
                root=root,
            )
        except BuildError as exc:
            raise InstallError(f"Auto-assembly failed: {exc}") from exc
        return

    raise InstallError(
        "Missing prebuilt SH-4 blobs and Ghidra is not installed. "
        "Download the prebuilt blobs zip from Releases and re-run with "
        "`--blobs-dir <blobs.zip>`, or install Ghidra 12.1.4 + JDK 21 and run "
        "`uv run python tools/build_firmware.py --assemble --app <APP.BIN>`."
    )


def _load_blobs_pair(
    required_ids: tuple[str, str],
    loaders: tuple[Callable[..., bytes], Callable[..., bytes]],
    ctx: InstallContext,
    *,
    app_path: Path | None = None,
) -> tuple[bytes, bytes]:
    _ensure_required_blobs(
        required_ids,
        blobs_dir=ctx.blobs_dir,
        app_path=app_path if app_path is not None else ctx.app_path,
        log=ctx.log,
        root=ctx.root,
    )
    with resolved_blobs_context(ctx.blobs_dir, root=ctx.root) as blobs:
        return (
            loaders[0](blobs.path_for(required_ids[0]), auto_assemble=False),
            loaders[1](blobs.path_for(required_ids[1]), auto_assemble=False),
        )


def _dump_or_reuse_backup(
    client: Sfl1Client,
    backup_dir: Path,
    *,
    port: str,
    source_unit_path: str = "/dev1/X2J/APP/APP.BIN",
    log: Callable[[str], None],
) -> tuple[Path, Path, bytes, dict[str, Any], bool]:
    """Probe live APP.BIN and reuse or stream a read-only backup + SHA-256 receipt."""
    live_size, live_crc = client.probe(PROBE_TARGET_BIN)
    log(f"[probe] Live {source_unit_path}: {live_size:,} B, CRC-32 {hex32(live_crc)}")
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

        dump_base_app(
            client,
            backup_path,
            progress_cb=_prog,
            preprobed=(live_size, live_crc),
        )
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
    """Validate firmware identity and return stock X2J92044 path for building."""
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


def _finalize_promoted_flash(
    transport: ByteTransport,
    target_path: Path,
    *,
    no_reboot: bool,
    log: Callable[[str], None],
) -> bool:
    cache_last_flashed(target_path, DEFAULT_LAST_FLASHED_CACHE)
    if no_reboot:
        return False
    log("[reboot] Clearing SRAM boot mode (0) and triggering clean normal reboot...")
    trigger_normal_reboot(transport)
    return True


def _build_local_app(
    ctx: InstallContext,
    app_path: Path,
    required_blobs: tuple[str, ...],
) -> tuple[dict[str, Any], Path | None, dict[str, Any] | None]:
    if not app_path.is_file():
        raise InstallError(f"Source APP.BIN not found: {app_path}")
    info = classify_app_image(app_path.read_bytes())
    build_source = _resolve_build_source(
        info, app_path, backup_dir=ctx.backup_dir, log=ctx.log, root=ctx.root
    )
    if build_source is None:
        return info, None, None
    _ensure_required_blobs(
        required_blobs,
        blobs_dir=ctx.blobs_dir,
        app_path=build_source,
        log=ctx.log,
        root=ctx.root,
    )
    summary = build_firmware(
        app_path=build_source,
        config_path=ctx.config_path,
        output_dir=ctx.out_dir,
        blobs_dir=ctx.blobs_dir,
        full_en=not ctx.no_en,
        bypass_mfd_vehicle_type_gate=not ctx.no_mfd_gate_patch,
        root=ctx.root,
    )
    return info, build_source, summary


def _run_offline_dry_run(ctx: InstallContext, app_path: Path) -> dict[str, Any]:
    info, _build_source, build_summary = _build_local_app(
        ctx, app_path, (*BUILD_REQUIRED_IDS, "mfd1")
    )
    if build_summary is None:
        return {
            "action": "already_patched",
            "firmware": info,
            "flashed": False,
            "rebooted": False,
        }
    ctx.log(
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


def _run_explicit_app_flash(ctx: InstallContext, app_path: Path) -> dict[str, Any]:
    info, build_source, build_summary = _build_local_app(
        ctx, app_path, (*BUILD_REQUIRED_IDS, "mfd1", *FLASHER_REQUIRED_IDS)
    )
    if build_source is None or build_summary is None:
        return {
            "action": "already_patched",
            "firmware": info,
            "flashed": False,
            "rebooted": False,
        }
    target_path = Path(build_summary["output_app"])
    target_bytes = target_path.read_bytes()

    resolved_port = ctx.port or find_default_08it_device(InstallError)
    if not ctx.yes:
        prompt = format_flash_prompt(
            FlashPromptSpec(
                resolved_port=resolved_port,
                target_path=target_path,
                target_size=len(target_bytes),
                build_summary=build_summary,
                stage_only=ctx.stage_only,
                no_reboot=ctx.no_reboot,
            )
        )
        if not ctx.confirm(prompt):
            ctx.log("[abort] Flashing cancelled by user.")
            return {
                "action": "aborted_by_user",
                "port": resolved_port,
                "firmware": info,
                "build": build_summary,
                "flashed": False,
                "rebooted": False,
            }

    stager_blob, miniloader_blob = _load_blobs_pair(
        (FLASHER_REQUIRED_IDS[0], FLASHER_REQUIRED_IDS[1]),
        (load_serial_flasher_blob, load_miniloader_blob),
        ctx,
        app_path=build_source,
    )
    ctx.log(f"[open] Connecting to 08IT USB CDC on {resolved_port}...")
    transport = open_serial_transport(resolved_port, error_cls=InstallError)
    rebooted = False
    try:
        live_hdr = read_live_app_header(transport)
        if live_hdr.release != "X2J92044":
            raise InstallError(
                f"Live unit firmware is {live_hdr.release} (family={live_hdr.family}), "
                "not X2J92044; refusing to stage X2J92044 SFL1 flasher. "
                "Use --backup-only or tools/bench_dump.py to back it up safely.",
                exit_code=2,
            )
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
                stage_only=ctx.stage_only,
                log=ctx.log,
            )
            promoted_for_reboot = bool(
                flash_report.get("promoted") and not ctx.no_reboot
            )
        finally:
            rc = exit_and_free_sfl1(
                transport, client, alloc_va, keep_ui=promoted_for_reboot
            )
            ctx.log(f"[exit] SFL1 exited cleanly (rc={rc}), stager RAM freed.")

        if flash_report.get("promoted"):
            rebooted = _finalize_promoted_flash(
                transport, target_path, no_reboot=ctx.no_reboot, log=ctx.log
            )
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


def _run_universal_backup_session(
    ctx: InstallContext,
    transport: ByteTransport,
    *,
    port: str,
    dumper_blob: bytes,
    miniloader_blob: bytes,
) -> tuple[BackupState, dict[str, Any]]:
    target = discover_target_primitives(transport)
    ctx.log(
        f"[discover] {target.release} (family={target.family}, "
        f"malloc={hex32(target.malloc_va)}, open={hex32(target.open_va)}, "
        f"cacheTextUpdate={hex32(target.cache_text_update_va)})"
    )
    with urd1_session(
        transport,
        target,
        dumper_blob,
        miniloader_blob,
        log=ctx.log,
        stage_fn=stage_and_enter_urd1,
        exit_fn=exit_and_free_urd1,
    ) as (_alloc_va, client, _ready):
        backup_path, receipt_path, _live_bytes, info, reused = _dump_or_reuse_backup(
            client,
            ctx.backup_dir,
            port=port,
            source_unit_path=target.path_bin,
            log=ctx.log,
        )
    return (
        BackupState(
            port=port,
            backup_path=backup_path,
            receipt_path=receipt_path,
            reused=reused,
            info=info,
        ),
        target.to_dict(),
    )


def _probe_live_header(ctx: InstallContext, resolved_port: str) -> LiveAppHeader:
    ctx.log(f"[open] Probing live firmware on {resolved_port} (read-only)...")
    transport = open_serial_transport(resolved_port, error_cls=InstallError)
    try:
        return read_live_app_header(transport)
    finally:
        transport.close()


def _open_and_run_universal_backup(
    ctx: InstallContext, resolved_port: str
) -> tuple[BackupState, dict[str, Any]]:
    dumper_blob, miniloader_blob = _load_blobs_pair(
        (DUMPER_REQUIRED_IDS[0], DUMPER_REQUIRED_IDS[1]),
        (load_universal_dumper_blob, load_universal_miniloader_blob),
        ctx,
    )
    ctx.log(
        f"[open] Connecting to 08IT USB CDC on {resolved_port} (universal read-only backup)..."
    )
    transport = open_serial_transport(resolved_port, error_cls=InstallError)
    try:
        return _run_universal_backup_session(
            ctx,
            transport,
            port=resolved_port,
            dumper_blob=dumper_blob,
            miniloader_blob=miniloader_blob,
        )
    finally:
        transport.close()


def _run_live_probe_install(ctx: InstallContext) -> dict[str, Any]:
    resolved_port = ctx.port or find_default_08it_device(InstallError)
    if ctx.backup_only:
        backup, discovery = _open_and_run_universal_backup(ctx, resolved_port)
        res = backup.result("backup_only")
        res["discovery"] = discovery
        return res

    live_hdr = _probe_live_header(ctx, resolved_port)
    if live_hdr.release != "X2J92044":
        ctx.log(
            f"[detect] Live firmware is {live_hdr.release} (family={live_hdr.family}, "
            "not X2J92044); using universal read-only dumper for safe backup."
        )
        backup, _discovery = _open_and_run_universal_backup(ctx, resolved_port)
        _resolve_build_source(
            backup.info,
            backup.backup_path,
            backup_dir=ctx.backup_dir,
            log=ctx.log,
            root=ctx.root,
        )
        return backup.result("backup_only")

    stager_blob, miniloader_blob = _load_blobs_pair(
        (FLASHER_REQUIRED_IDS[0], FLASHER_REQUIRED_IDS[1]),
        (load_serial_flasher_blob, load_miniloader_blob),
        ctx,
    )
    ctx.log(f"[open] Connecting to 08IT USB CDC on {resolved_port}...")
    transport = open_serial_transport(resolved_port, error_cls=InstallError)
    alloc_va = 0
    active_client: Sfl1Client | None = None
    try:
        alloc_va, client, _ready = stage_and_enter_sfl1(
            transport, stager_blob, miniloader_blob=miniloader_blob
        )
        active_client = client

        backup_path, receipt_path, _live_bytes, info, reused = _dump_or_reuse_backup(
            client, ctx.backup_dir, port=resolved_port, log=ctx.log
        )
        backup = BackupState(
            port=resolved_port,
            backup_path=backup_path,
            receipt_path=receipt_path,
            reused=reused,
            info=info,
        )

        build_source = _resolve_build_source(
            info, backup_path, backup_dir=ctx.backup_dir, log=ctx.log, root=ctx.root
        )
        if build_source is None:
            return backup.result("already_patched")

        _ensure_required_blobs(
            (*BUILD_REQUIRED_IDS, "mfd1"),
            blobs_dir=ctx.blobs_dir,
            app_path=build_source,
            log=ctx.log,
            root=ctx.root,
        )
        build_summary = build_firmware(
            app_path=build_source,
            config_path=ctx.config_path,
            output_dir=ctx.out_dir,
            blobs_dir=ctx.blobs_dir,
            full_en=not ctx.no_en,
            bypass_mfd_vehicle_type_gate=not ctx.no_mfd_gate_patch,
            root=ctx.root,
        )
        target_path = Path(build_summary["output_app"])
        target_bytes = target_path.read_bytes()

        if ctx.dry_run:
            ctx.log(
                f"[dry-run] Built {target_path} ({len(target_bytes):,} B, "
                f"CRC-32 {build_summary['crc32']}); skipping flash."
            )
            return backup.result("dry_run", build_summary=build_summary)

        if not ctx.yes:
            prompt = format_flash_prompt(
                FlashPromptSpec(
                    resolved_port=resolved_port,
                    target_path=target_path,
                    target_size=len(target_bytes),
                    build_summary=build_summary,
                    stage_only=ctx.stage_only,
                    no_reboot=ctx.no_reboot,
                    backup_path=backup_path,
                )
            )
            if not ctx.confirm(prompt):
                ctx.log("[abort] Flashing cancelled by user.")
                return backup.result("aborted_by_user", build_summary=build_summary)

        flash_report = execute_flash_session(
            client,
            target_bytes,
            base_candidates=[
                backup_path,
                build_source,
                DEFAULT_LAST_FLASHED_CACHE,
                DEFAULT_STOCK_BASE,
            ],
            stage_only=ctx.stage_only,
            log=ctx.log,
        )

        promoted_for_reboot = bool(flash_report.get("promoted") and not ctx.no_reboot)
        rc = exit_and_free_sfl1(
            transport, client, alloc_va, keep_ui=promoted_for_reboot
        )
        active_client = None
        ctx.log(f"[exit] SFL1 exited cleanly (rc={rc}), stager RAM freed.")

        rebooted = False
        if flash_report.get("promoted"):
            rebooted = _finalize_promoted_flash(
                transport, target_path, no_reboot=ctx.no_reboot, log=ctx.log
            )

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
        if active_client is not None:
            with contextlib.suppress(
                SerialFlashError,
                SerialTransportError,
                ConsoleResponseSessionError,
                OSError,
                RuntimeError,
            ):
                rc = exit_and_free_sfl1(transport, active_client, alloc_va)
                ctx.log(f"[exit] SFL1 exited cleanly (rc={rc}), stager RAM freed.")
        transport.close()


def run_installer(  # noqa: PLR0913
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
    no_mfd_gate_patch: bool = False,
    yes: bool = False,
    log: Callable[[str], None] = print,
    confirm_fn: Callable[[str], bool] | None = None,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Execute the end-to-end backup, validate, build, flash, and reboot workflow."""
    ctx = InstallContext(
        port=port,
        app_path=app_path,
        config_path=(
            config_path
            if config_path is not None
            else resolve_default_config_toml(root)
        ),
        blobs_dir=blobs_dir,
        backup_dir=backup_dir,
        out_dir=out_dir,
        backup_only=backup_only,
        dry_run=dry_run,
        stage_only=stage_only,
        no_reboot=no_reboot,
        no_en=no_en,
        no_mfd_gate_patch=no_mfd_gate_patch,
        yes=yes,
        log=log,
        confirm=confirm_fn if confirm_fn is not None else default_confirm,
        root=root,
    )

    if app_path is not None and dry_run and not backup_only:
        return _run_offline_dry_run(ctx, app_path)
    if app_path is not None and not backup_only:
        return _run_explicit_app_flash(ctx, app_path)
    return _run_live_probe_install(ctx)


def build_arg_parser() -> argparse.ArgumentParser:
    return _build_arg_parser(
        default_backup_dir=DEFAULT_BACKUP_DIR,
        default_out_dir=DEFAULT_OUT_DIR,
    )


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
            no_mfd_gate_patch=args.no_mfd_gate_patch,
            yes=args.yes,
        )
    except (
        InstallError,
        UniversalDumpError,
        SerialFlashError,
        SerialTransportError,
        ConsoleResponseSessionError,
        BuildError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code if isinstance(exc, InstallError) else 1

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

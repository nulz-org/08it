"""Unified SH-4 firmware build system for Nissan/Infiniti 08IT (X2J92044).

Provides a single declarative manifest (`SH4_MODULES`) and CLI for:
  - Listing all active SH-4 assembly modules and local build status (`--list`)
  - Incrementally assembling stale/missing SH-4 modules via Ghidra (`--assemble`)
  - Packaging prebuilt SH-4 blobs + MFD1 + SHA-256 manifest (`--package-blobs`)
  - Building complete persistent `APP0001` + USB PLD update tree (`--build`)
    using either local `work/` blobs or `--blobs-dir <dir-or-zip>` (no Ghidra
    or `X2ED2001` required)
  - Compiling standalone hot-reloadable `/MFD/config.bin` (`--config-only`)
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import argparse

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools._build_firmware.blobs import (  # noqa: E402
    ResolvedBlobs,
    _safe_extract_zip,
    build_config_only,
    build_firmware,
    package_blobs,
    resolved_blobs_context,
    verify_blobs_manifest,
)
from tools._build_firmware.bot_usb import (  # noqa: E402
    BOT_USB_APP_MAX_SIZE,
    BOT_USB_APP_MIN_SIZE,
    BOT_USB_DEFAULT_FILENAME,
    emit_bot_usb_tree,
    stage_bot_usb_to_volume,
    validate_cold_boot_usb_app,
    verify_bot_usb_tree,
)
from tools._build_firmware.cli import build_arg_parser  # noqa: E402
from tools._build_firmware.manifest import (  # noqa: E402
    BLOBS_MANIFEST_NAME,
    BLOBS_MANIFEST_SCHEMA_VERSION,
    BUILD_REQUIRED_IDS,
    CARPLAY_MODULE,
    DEFAULT_BUILD_OUTPUT,
    DEFAULT_STAGE0_BIN,
    DEFAULT_STAGE1_BIN,
    DUMPER_REQUIRED_IDS,
    FLASHER_REQUIRED_IDS,
    GHIDRA_HEADLESS_SCRIPT,
    GHIDRA_PROGRAM_NAME,
    GHIDRA_PROJECT_DIR,
    GHIDRA_PROJECT_NAME,
    GHIDRA_SCRIPTS_DIR,
    GHIDRA_SYNTHETIC_PROGRAM_NAME,
    GHIDRA_SYNTHETIC_PROJECT_NAME,
    SH4_MODULES,
    BuildError,
    Sh4ModuleSpec,
    crc32_u32,
    iter_modules,
    list_modules_manifest,
    module_by_id,
    rel_to_root,
    resolve_default_config_toml,
    sha256_bytes,
    sha256_file,
)
from tools.app_mfd_stage1 import (  # noqa: E402
    DEFAULT_STAGE1_MFD1,
    build_stage1_container,
)
from tools.bench_serial_flash import DEFAULT_STOCK_BASE  # noqa: E402

__all__ = [
    "BLOBS_MANIFEST_NAME",
    "BLOBS_MANIFEST_SCHEMA_VERSION",
    "BOT_USB_APP_MAX_SIZE",
    "BOT_USB_APP_MIN_SIZE",
    "BOT_USB_DEFAULT_FILENAME",
    "BUILD_REQUIRED_IDS",
    "CARPLAY_MODULE",
    "DEFAULT_BUILD_OUTPUT",
    "DEFAULT_STAGE0_BIN",
    "DEFAULT_STAGE1_BIN",
    "DEFAULT_STAGE1_MFD1",
    "DUMPER_REQUIRED_IDS",
    "FLASHER_REQUIRED_IDS",
    "GHIDRA_HEADLESS_SCRIPT",
    "GHIDRA_PROGRAM_NAME",
    "GHIDRA_PROJECT_DIR",
    "GHIDRA_PROJECT_NAME",
    "GHIDRA_SCRIPTS_DIR",
    "GHIDRA_SYNTHETIC_PROGRAM_NAME",
    "GHIDRA_SYNTHETIC_PROJECT_NAME",
    "ROOT",
    "SH4_MODULES",
    "BuildError",
    "ResolvedBlobs",
    "Sh4ModuleSpec",
    "_safe_extract_zip",
    "assemble_all",
    "assemble_module",
    "build_arg_parser",
    "build_config_only",
    "build_firmware",
    "build_stage1_mfd1",
    "check_ghidra_available",
    "crc32_u32",
    "emit_bot_usb_tree",
    "ensure_ghidra_project",
    "iter_modules",
    "list_modules_manifest",
    "main",
    "module_by_id",
    "package_blobs",
    "resolve_default_config_toml",
    "resolved_blobs_context",
    "sha256_bytes",
    "sha256_file",
    "stage_bot_usb_to_volume",
    "validate_cold_boot_usb_app",
    "verify_blobs_manifest",
    "verify_bot_usb_tree",
]


def _homebrew_prefix(formula: str) -> Path | None:
    brew = shutil.which("brew")
    if brew is None:
        return None
    res = subprocess.run(  # noqa: S603
        [brew, "--prefix", formula],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return None
    out = res.stdout.strip()
    return Path(out) if out else None


def check_ghidra_available(root: Path = ROOT) -> tuple[bool, str]:
    """Check whether Ghidra and JDK >= 21 are available without spawning a JVM."""
    wrapper = root / GHIDRA_HEADLESS_SCRIPT
    if not wrapper.is_file():
        return False, f"Missing Ghidra headless wrapper: {wrapper}"

    ghidra_env = os.environ.get("GHIDRA_HOME", "").strip()
    if ghidra_env:
        ghidra_home = Path(ghidra_env)
    else:
        brew_ghidra = _homebrew_prefix("ghidra")
        if brew_ghidra is None:
            return (
                False,
                "GHIDRA_HOME is not set and Homebrew ghidra was not found.",
            )
        ghidra_home = brew_ghidra / "libexec"

    analyze_headless = ghidra_home / "support" / "analyzeHeadless"
    app_props = ghidra_home / "Ghidra" / "application.properties"
    if not (
        analyze_headless.is_file()
        and os.access(analyze_headless, os.X_OK)
        and app_props.is_file()
    ):
        return False, f"Usable Ghidra installation not found at {ghidra_home}"

    java_env = os.environ.get("GHIDRA_JAVA_HOME", "").strip()
    if java_env:
        java_home = Path(java_env)
    else:
        brew_jdk = _homebrew_prefix("openjdk@21")
        if brew_jdk is None:
            return (
                False,
                "GHIDRA_JAVA_HOME is not set and Homebrew openjdk@21 was not found.",
            )
        java_home = brew_jdk / "libexec" / "openjdk.jdk" / "Contents" / "Home"

    java_bin = java_home / "bin" / "java"
    if not (java_bin.is_file() and os.access(java_bin, os.X_OK)):
        return False, f"Executable JDK bin/java not found at {java_bin}"

    return True, f"Ghidra ready ({ghidra_home}, JDK {java_home})"


def _import_ghidra_binary(
    *,
    root: Path,
    proj_dir: Path,
    proj_name: str,
    binary_path: Path,
    error_label: str,
) -> None:
    cmd = [
        str(root / GHIDRA_HEADLESS_SCRIPT),
        str(proj_dir),
        proj_name,
        "-import",
        str(binary_path.resolve()),
        "-processor",
        "SuperH4:LE:32:default",
        "-loader",
        "BinaryLoader",
        "-loader-baseAddr",
        "0x08002000",
        "-noanalysis",
    ]
    res = subprocess.run(  # noqa: S603
        cmd, cwd=root, capture_output=True, text=True, check=False
    )
    gpr_path = proj_dir / f"{proj_name}.gpr"
    if res.returncode != 0 or not gpr_path.is_file():
        raise BuildError(
            f"Failed to {error_label} (rc={res.returncode}):\n"
            f"{res.stdout[-2000:]}\n{res.stderr[-2000:]}"
        )


def ensure_ghidra_project(
    *,
    app_path: Path | None = None,
    synthetic_project: bool = False,
    root: Path = ROOT,
) -> tuple[Path, str, str]:
    """Ensure a SuperH4:LE:32:default Ghidra project exists and return (gpr, proj, prog)."""
    proj_dir = root / GHIDRA_PROJECT_DIR
    if synthetic_project:
        proj_name = GHIDRA_SYNTHETIC_PROJECT_NAME
        prog_name = GHIDRA_SYNTHETIC_PROGRAM_NAME
        gpr_path = proj_dir / f"{proj_name}.gpr"
        if gpr_path.is_file():
            return gpr_path, proj_name, prog_name
        proj_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="sh4-asm-seed-") as td:
            dummy_bin = Path(td) / prog_name
            dummy_bin.write_bytes(b"\x00" * 16)
            _import_ghidra_binary(
                root=root,
                proj_dir=proj_dir,
                proj_name=proj_name,
                binary_path=dummy_bin,
                error_label="bootstrap synthetic Ghidra project",
            )
        return gpr_path, proj_name, prog_name

    proj_name = GHIDRA_PROJECT_NAME
    prog_name = GHIDRA_PROGRAM_NAME
    gpr_path = proj_dir / f"{proj_name}.gpr"
    if gpr_path.is_file():
        return gpr_path, proj_name, prog_name

    candidate_app = app_path
    if candidate_app is None:
        default_app = root / rel_to_root(DEFAULT_STOCK_BASE)
        if default_app.is_file():
            candidate_app = default_app
    if candidate_app is None or not candidate_app.is_file():
        raise BuildError(
            f"Ghidra project {gpr_path} does not exist and no APP.BIN was found. "
            "Pass --app path/to/APP.BIN to bootstrap the project, pass "
            "--synthetic-project to assemble SH-4 modules without APP.BIN, or "
            "pass --blobs-dir <dir-or-zip> to build without Ghidra."
        )
    proj_dir.mkdir(parents=True, exist_ok=True)
    _import_ghidra_binary(
        root=root,
        proj_dir=proj_dir,
        proj_name=proj_name,
        binary_path=candidate_app,
        error_label=f"import {candidate_app} into Ghidra project",
    )
    return gpr_path, proj_name, prog_name


def _listing_high_water(lst_path: Path | None, origin_va: int) -> int:
    if lst_path is None or not lst_path.is_file():
        return 0
    high_water = 0
    for line in lst_path.read_text(encoding="utf-8").splitlines():
        lm = re.match(r"^([0-9a-fA-F]{8})\s+([0-9a-fA-F]+)\s", line)
        if lm:
            addr = int(lm.group(1), 16)
            nbytes = len(lm.group(2)) // 2
            high_water = max(high_water, addr - origin_va + nbytes)
    return high_water


def _trim_assembled_blob(
    raw: bytes,
    spec: Sh4ModuleSpec,
    stdout: str,
    *,
    lst_path: Path | None = None,
) -> bytes:
    if spec.trim_mode == "fixed":
        if len(raw) != spec.max_size:
            raise BuildError(
                f"{spec.id}: expected fixed size {spec.max_size} B, got {len(raw)} B"
            )
        return raw
    if spec.trim_mode == "trim_zero_u32":
        end = len(raw)
        while end > 64 and raw[end - 4 : end] == b"\x00\x00\x00\x00":
            end -= 4
        end = (end + 3) & ~3
        blob = raw[:end]
        if len(blob) == 0 or len(blob) > spec.max_size:
            raise BuildError(f"{spec.id}: trimmed blob size out of bounds: {len(blob)}")
        return blob
    if spec.trim_mode == "used_align4":
        m = re.search(r"V36_ASM status=PASS\b.*?used=(\d+)", stdout)
        if m is None:
            raise BuildError(
                f"{spec.id}: AssembleSh4 did not report V36_ASM PASS:\n{stdout[-1000:]}"
            )
        used = int(m.group(1))
        high_water = _listing_high_water(lst_path, spec.origin_va)
        code_len = (max(used, high_water) + 3) & ~3
        blob = raw[:code_len]
        if len(blob) == 0 or len(blob) > spec.max_size:
            raise BuildError(f"{spec.id}: unexpected assembled size: {len(blob)}")
        return blob
    raise BuildError(f"Unsupported trim_mode {spec.trim_mode!r} for {spec.id}")


def assemble_module(
    spec: Sh4ModuleSpec,
    *,
    force: bool = False,
    project_name: str = GHIDRA_PROJECT_NAME,
    program_name: str = GHIDRA_PROGRAM_NAME,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Assemble one SH-4 module incrementally (skipping up-to-date outputs)."""
    src_path = root / spec.source
    out_path = root / spec.output_path
    lst_path = root / spec.listing_path
    if not src_path.is_file():
        raise BuildError(f"Missing SH-4 source for {spec.id}: {src_path}")

    if (
        not force
        and out_path.is_file()
        and out_path.stat().st_mtime >= src_path.stat().st_mtime
    ):
        existing = out_path.read_bytes()
        return {
            "id": spec.id,
            "action": "skipped_up_to_date",
            "output_path": str(spec.output_path),
            "size_bytes": len(existing),
            "sha256": sha256_bytes(existing),
        }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    raw_path = (
        out_path.with_suffix(".raw.bin") if spec.trim_mode != "fixed" else out_path
    )
    if raw_path != out_path:
        raw_path.unlink(missing_ok=True)
    lst_path.unlink(missing_ok=True)

    cmd = [
        str(root / GHIDRA_HEADLESS_SCRIPT),
        str(root / GHIDRA_PROJECT_DIR),
        project_name,
        "-process",
        program_name,
        "-noanalysis",
        "-readOnly",
        "-scriptPath",
        str(root / GHIDRA_SCRIPTS_DIR),
        "-postScript",
        "AssembleSh4.java",
        str(src_path),
        str(raw_path),
        f"0x{spec.origin_va:08x}",
        f"0x{spec.end_va:08x}",
        spec.fill_pattern,
        str(lst_path),
    ]
    res = subprocess.run(  # noqa: S603
        cmd, cwd=root, capture_output=True, text=True, check=False
    )
    if res.returncode != 0 or not raw_path.is_file():
        raise BuildError(
            f"AssembleSh4 failed for {spec.id} (rc={res.returncode}):\n"
            f"{res.stdout[-2000:]}\n{res.stderr[-2000:]}"
        )
    raw = raw_path.read_bytes()
    blob = _trim_assembled_blob(raw, spec, res.stdout, lst_path=lst_path)
    out_path.write_bytes(blob)
    return {
        "id": spec.id,
        "action": "assembled",
        "output_path": str(spec.output_path),
        "size_bytes": len(blob),
        "headroom_bytes": spec.max_size - len(blob),
        "sha256": sha256_bytes(blob),
    }


def build_stage1_mfd1(
    *,
    stage1_bin_path: Path | None = None,
    out_mfd1_path: Path | None = None,
    force: bool = False,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Build the MFD1 container from assembled stage-1 payload."""
    src = stage1_bin_path if stage1_bin_path is not None else root / DEFAULT_STAGE1_BIN
    dst = out_mfd1_path if out_mfd1_path is not None else root / DEFAULT_STAGE1_MFD1
    if not src.is_file():
        raise BuildError(f"Missing assembled stage-1 payload: {src}")

    if not force and dst.is_file() and dst.stat().st_mtime >= src.stat().st_mtime:
        existing = dst.read_bytes()
        return {
            "id": "mfd1",
            "action": "skipped_up_to_date",
            "output_path": str(DEFAULT_STAGE1_MFD1),
            "size_bytes": len(existing),
            "sha256": sha256_bytes(existing),
        }

    container = build_stage1_container(src.read_bytes())
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(container)
    return {
        "id": "mfd1",
        "action": "built",
        "output_path": str(DEFAULT_STAGE1_MFD1),
        "size_bytes": len(container),
        "sha256": sha256_bytes(container),
    }


def assemble_all(  # noqa: PLR0913
    *,
    force: bool = False,
    app_path: Path | None = None,
    synthetic_project: bool = False,
    include_carplay: bool = False,
    module_ids: tuple[str, ...] | None = None,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Check Ghidra/JDK, ensure project exists, incrementally assemble modules + MFD1."""
    specs = iter_modules(include_carplay=include_carplay)
    if module_ids is not None:
        wanted = set(module_ids)
        specs = tuple(s for s in specs if s.id in wanted)

    needs_ghidra = force or any(
        not (root / s.output_path).is_file()
        or (root / s.source).stat().st_mtime > (root / s.output_path).stat().st_mtime
        for s in specs
    )
    proj_name = (
        GHIDRA_SYNTHETIC_PROJECT_NAME if synthetic_project else GHIDRA_PROJECT_NAME
    )
    prog_name = (
        GHIDRA_SYNTHETIC_PROGRAM_NAME if synthetic_project else GHIDRA_PROGRAM_NAME
    )
    if needs_ghidra:
        ok, detail = check_ghidra_available(root)
        if not ok:
            raise BuildError(
                f"Cannot assemble SH-4 modules: {detail} "
                "Install Ghidra 12.1.4 + JDK 21 (or set GHIDRA_HOME / GHIDRA_JAVA_HOME), "
                "or pass --blobs-dir <dir-or-zip> to use prebuilt blobs."
            )
        _, proj_name, prog_name = ensure_ghidra_project(
            app_path=app_path,
            synthetic_project=synthetic_project,
            root=root,
        )

    results = [
        assemble_module(
            spec,
            force=force,
            project_name=proj_name,
            program_name=prog_name,
            root=root,
        )
        for spec in specs
    ]
    mfd1_result: dict[str, Any] | None = None
    if any(s.id == "stage1" for s in specs):
        stage1_rebuilt = any(
            r["id"] == "stage1" and r["action"] == "assembled" for r in results
        )
        mfd1_result = build_stage1_mfd1(force=(force or stage1_rebuilt), root=root)
    return {
        "assembled_count": sum(1 for r in results if r["action"] == "assembled"),
        "skipped_count": sum(1 for r in results if r["action"] == "skipped_up_to_date"),
        "modules": results,
        "mfd1": mfd1_result,
    }


def _dispatch_cli(
    parser: argparse.ArgumentParser, args: argparse.Namespace
) -> dict[str, Any]:
    if args.list:
        result = list_modules_manifest(include_carplay=args.include_carplay)
    elif args.assemble:
        result = assemble_all(
            force=args.force,
            app_path=args.app,
            synthetic_project=args.synthetic_project,
            include_carplay=args.include_carplay,
        )
    elif args.package_blobs is not None:
        result = package_blobs(
            args.package_blobs,
            include_carplay=args.include_carplay,
        )
    elif args.build:
        if args.app is None:
            parser.error("--build requires --app <APP.BIN>")
        out_dir = args.output if args.output is not None else DEFAULT_BUILD_OUTPUT
        result = build_firmware(
            app_path=args.app,
            config_path=args.config,
            output_dir=out_dir,
            blobs_dir=args.blobs_dir,
            full_en=not args.no_en,
            bypass_mfd_vehicle_type_gate=not args.no_mfd_gate_patch,
            emit_bot_usb=args.bot_usb,
            verify_qemu=args.verify_qemu,
            qemu_executable=args.qemu,
        )
    elif args.config_only:
        if args.output is None:
            parser.error("--config-only requires --output <config.bin>")
        result = build_config_only(
            config_path=args.config,
            output_path=args.output,
        )
    elif args.verify_bot_usb is not None:
        result = verify_bot_usb_tree(
            args.verify_bot_usb,
            expected_family=args.family,
            allow_foreign_top_level=args.volume,
        )
    elif args.write_bot_usb is not None:
        tree_dir = (
            args.bot_usb_tree
            if args.bot_usb_tree is not None
            else DEFAULT_BUILD_OUTPUT / "bot-usb-install"
        )
        result = stage_bot_usb_to_volume(
            tree_dir,
            args.write_bot_usb,
            expected_family=args.family,
            dry_run=args.dry_run,
        )
    else:
        parser.error("No action selected")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        result = _dispatch_cli(parser, args)
    except BuildError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

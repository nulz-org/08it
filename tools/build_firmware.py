#!/usr/bin/env python3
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

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any, Iterator
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import app_mfd_persistent_bundle as _bundle
from tools.app_carplay_streamer import (
    CARPLAY_CODE_MAX_SIZE,
    CARPLAY_VA,
    DEFAULT_CARPLAY_BIN as CARPLAY_DEFAULT_BIN,
    SOURCE_PATH as CARPLAY_SOURCE_PATH,
)
from tools.app_mfd_ecu_control import (
    DEFAULT_ECU_CTRL_ASM,
    DEFAULT_ECU_CTRL_BIN,
    ECU_CTRL_CODE_MAX_SIZE,
    ECU_CTRL_VA,
)
from tools.app_mfd_monitor import (
    DEFAULT_MFD_MON_ASM,
    DEFAULT_MFD_MON_BIN,
    MFD_MON_CODE_MAX_SIZE,
    MFD_MON_VA,
)
from tools.app_mfd_persistent_bundle import (
    DEFAULT_AUTOLOAD_BIN,
    EMBEDDED_CODE_SIZE,
    EMBEDDED_CODE_VA,
    compose_persistent_app,
    emit_pld_tree,
    verify_persistent_bundle_in_qemu,
)
from tools.app_mfd_phase_c import (
    DEFAULT_PHASE_C_ASM,
    DEFAULT_PHASE_C_BIN,
    PHASE_C_CODE_MAX_SIZE,
    PHASE_C_VA,
)
from tools.app_mfd_ram_module import (
    CODE_CAVE_ADDRESS,
    CODE_CAVE_END_EXCLUSIVE,
    STAGE0_SOURCE_LOGICAL_PATH,
)
from tools.app_mfd_stage1 import (
    DEFAULT_STAGE1_MFD1,
    STAGE1_ENTRY_ADDRESS,
    STAGE1_PAYLOAD_END_EXCLUSIVE,
    STAGE1_SOURCE_LOGICAL_PATH,
    build_stage1_container,
)
from tools.app_mfd_toml_compiler import (
    DEFAULT_TOML_COMPILER_BIN,
    TOML_COMPILER_CAVE_END,
    TOML_COMPILER_VA,
)
from tools.app_mfd_ui import (
    DEFAULT_MFD_UI_ASM,
    DEFAULT_MFD_UI_BIN,
    MFD_UI_CODE_MAX_SIZE,
    MFD_UI_VA,
)
from tools.app_mfd_v6_config_module import (
    DEFAULT_V6_ASM,
    DEFAULT_V6_CODE_BIN,
    V6_CODE_MAX_SIZE,
)
from tools.bench_serial_flash import (
    DEFAULT_MINILOADER_ASM,
    DEFAULT_MINILOADER_BIN,
    DEFAULT_MINILOADER_MAX_SIZE,
    DEFAULT_STAGER_ASM,
    DEFAULT_STAGER_BIN,
    DEFAULT_STAGER_MAX_SIZE,
    DEFAULT_STOCK_BASE,
)
from tools.qemu_sh4_execution import MODULE_BASE
from tools.mfd_config import compile_mfd_config_toml

GHIDRA_PROJECT_DIR = Path("work/ghidra-projects")
GHIDRA_PROJECT_NAME = "v36mfd-app"
GHIDRA_PROGRAM_NAME = "APP.BIN"
GHIDRA_SYNTHETIC_PROJECT_NAME = "v36mfd-sh4-asm"
GHIDRA_SYNTHETIC_PROGRAM_NAME = "SH4_ASM.BIN"
GHIDRA_HEADLESS_SCRIPT = Path("tools/ghidra/headless-analyze.sh")
GHIDRA_SCRIPTS_DIR = Path("tools/ghidra")

BLOBS_MANIFEST_NAME = "MANIFEST.json"
BLOBS_MANIFEST_SCHEMA_VERSION = 1

DEFAULT_STAGE0_BIN = Path(
    "work/ghidra-exports/ram-module/app-mfd-ram-module-stage0-publish-after-init.bin"
)
DEFAULT_STAGE1_BIN = Path("work/ghidra-exports/stage1/app-mfd-stage1-v5.bin")
DEFAULT_BUILD_OUTPUT = Path("work/out")


class BuildError(RuntimeError):
    """Raised when assembly, blob verification, packaging, or firmware build fails."""


@dataclass(frozen=True)
class Sh4ModuleSpec:
    """Declarative specification for one Ghidra-assembled SH-4 binary module."""

    id: str
    source: Path
    origin_va: int
    end_va: int
    fill_pattern: str
    output_path: Path
    trim_mode: str  # "fixed" | "trim_zero_u32" | "used_align4"
    description: str
    optional: bool = False

    @property
    def max_size(self) -> int:
        return self.end_va - self.origin_va

    @property
    def listing_path(self) -> Path:
        return self.output_path.with_suffix(".lst")

    @property
    def archive_name(self) -> str:
        return self.output_path.name


def _rel_to_root(path: Path) -> Path:
    return path.relative_to(ROOT) if path.is_absolute() else path


SH4_MODULES: tuple[Sh4ModuleSpec, ...] = (
    Sh4ModuleSpec(
        id="stage0",
        source=Path(STAGE0_SOURCE_LOGICAL_PATH),
        origin_va=CODE_CAVE_ADDRESS,
        end_va=CODE_CAVE_END_EXCLUSIVE,
        fill_pattern="0900",
        output_path=DEFAULT_STAGE0_BIN,
        trim_mode="fixed",
        description="Stage-0 code-cave hook wrappers and /x/MFD1 loader",
    ),
    Sh4ModuleSpec(
        id="stage1",
        source=Path(STAGE1_SOURCE_LOGICAL_PATH),
        origin_va=STAGE1_ENTRY_ADDRESS,
        end_va=STAGE1_PAYLOAD_END_EXCLUSIVE,
        fill_pattern="0900",
        output_path=DEFAULT_STAGE1_BIN,
        trim_mode="fixed",
        description="Stage-1 persistent MFD core (wrapped into MFD1 container)",
    ),
    Sh4ModuleSpec(
        id="autoload",
        source=Path("patches/app-mfd-embedded-autoload.s"),
        origin_va=EMBEDDED_CODE_VA,
        end_va=EMBEDDED_CODE_VA + EMBEDDED_CODE_SIZE,
        fill_pattern="0000",
        output_path=_rel_to_root(DEFAULT_AUTOLOAD_BIN),
        trim_mode="fixed",
        description="Cold-boot embedded autoload, USB PLD/eject hooks, and dial formatter",
    ),
    Sh4ModuleSpec(
        id="mfdm_v6",
        source=_rel_to_root(DEFAULT_V6_ASM),
        origin_va=MODULE_BASE,
        end_va=MODULE_BASE + V6_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=_rel_to_root(DEFAULT_V6_CODE_BIN),
        trim_mode="trim_zero_u32",
        description="MFDM-v6 position-independent custom MFD runtime (CAN/layout/graphs)",
    ),
    Sh4ModuleSpec(
        id="toml_compiler",
        source=Path("patches/app-mfd-toml-compiler.s"),
        origin_va=TOML_COMPILER_VA,
        end_va=TOML_COMPILER_CAVE_END,
        fill_pattern="0000",
        output_path=_rel_to_root(DEFAULT_TOML_COMPILER_BIN),
        trim_mode="trim_zero_u32",
        description="On-device SH-4 TOML parser and MFDC v3 overlay compiler",
    ),
    Sh4ModuleSpec(
        id="mfd_ui",
        source=_rel_to_root(DEFAULT_MFD_UI_ASM),
        origin_va=MFD_UI_VA,
        end_va=MFD_UI_VA + MFD_UI_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=_rel_to_root(DEFAULT_MFD_UI_BIN),
        trim_mode="trim_zero_u32",
        description="MFD_UI companion plugin (Settings screen, banks, picker UI)",
    ),
    Sh4ModuleSpec(
        id="mfd_log",
        source=_rel_to_root(DEFAULT_PHASE_C_ASM),
        origin_va=PHASE_C_VA,
        end_va=PHASE_C_VA + PHASE_C_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=_rel_to_root(DEFAULT_PHASE_C_BIN),
        trim_mode="trim_zero_u32",
        description="MFD_LOG companion plugin (50 Hz MLVLG v2 datalogger and accel timer)",
    ),
    Sh4ModuleSpec(
        id="ecu_ctrl",
        source=_rel_to_root(DEFAULT_ECU_CTRL_ASM),
        origin_va=ECU_CTRL_VA,
        end_va=ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=_rel_to_root(DEFAULT_ECU_CTRL_BIN),
        trim_mode="trim_zero_u32",
        description="ECU_CTRL companion plugin (0x6FF TX / 0x6F8 ACK interactive widgets)",
    ),
    Sh4ModuleSpec(
        id="mfd_mon",
        source=_rel_to_root(DEFAULT_MFD_MON_ASM),
        origin_va=MFD_MON_VA,
        end_va=MFD_MON_VA + MFD_MON_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=_rel_to_root(DEFAULT_MFD_MON_BIN),
        trim_mode="trim_zero_u32",
        description="MFD_MON companion plugin (tabular views, warnings, peak hold)",
    ),
    Sh4ModuleSpec(
        id="carplay_streamer",
        source=_rel_to_root(CARPLAY_SOURCE_PATH),
        origin_va=CARPLAY_VA,
        end_va=CARPLAY_VA + CARPLAY_CODE_MAX_SIZE,
        fill_pattern="0000",
        output_path=_rel_to_root(CARPLAY_DEFAULT_BIN),
        trim_mode="trim_zero_u32",
        description="CARPLAY companion plugin (CP08 v1 USB 2.0 HS Bulk streamer, ABI v2.0)",
    ),
    Sh4ModuleSpec(
        id="serial_flasher",
        source=_rel_to_root(DEFAULT_STAGER_ASM),
        origin_va=0x00000000,
        end_va=DEFAULT_STAGER_MAX_SIZE,
        fill_pattern="0000",
        output_path=_rel_to_root(DEFAULT_STAGER_BIN),
        trim_mode="used_align4",
        description="SFL1 position-independent USB CDC APP.BIN serial flasher stager",
    ),
    Sh4ModuleSpec(
        id="serial_miniloader",
        source=_rel_to_root(DEFAULT_MINILOADER_ASM),
        origin_va=0x00000000,
        end_va=DEFAULT_MINILOADER_MAX_SIZE,
        fill_pattern="0000",
        output_path=_rel_to_root(DEFAULT_MINILOADER_BIN),
        trim_mode="used_align4",
        description="MRL1 raw-binary RAM micro-loader for fast SFL1 staging",
    ),
)

CARPLAY_MODULE = next(spec for spec in SH4_MODULES if spec.id == "carplay_streamer")

# Module IDs required to build persistent APP0001 (stage0 is verified from refs/).
BUILD_REQUIRED_IDS: tuple[str, ...] = (
    "autoload",
    "mfdm_v6",
    "toml_compiler",
    "mfd_ui",
    "mfd_log",
    "ecu_ctrl",
    "mfd_mon",
    "carplay_streamer",
)
FLASHER_REQUIRED_IDS: tuple[str, ...] = ("serial_flasher", "serial_miniloader")


def iter_modules(*, include_carplay: bool = False) -> tuple[Sh4ModuleSpec, ...]:
    """Return active SH-4 module specs (carplay_streamer is now a core Layer 2 plugin)."""
    _ = include_carplay
    return SH4_MODULES


def module_by_id(module_id: str, *, include_carplay: bool = True) -> Sh4ModuleSpec:
    for spec in iter_modules(include_carplay=include_carplay):
        if spec.id == module_id:
            return spec
    raise KeyError(f"Unknown SH-4 module id: {module_id!r}")


def resolve_default_config_toml(root: Path = ROOT) -> Path:
    """Resolve the default MFD TOML config (configs/custom-mfd.toml)."""
    return root / "configs/custom-mfd.toml"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def crc32_u32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# --list manifest
# ---------------------------------------------------------------------------


def list_modules_manifest(
    *,
    include_carplay: bool = False,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Build a JSON-serializable manifest of all SH-4 modules and local build state."""
    modules_out: list[dict[str, Any]] = []
    for spec in iter_modules(include_carplay=include_carplay):
        src_path = root / spec.source
        out_path = root / spec.output_path
        exists = out_path.is_file()
        stale = False
        size_bytes: int | None = None
        if exists:
            size_bytes = out_path.stat().st_size
            if src_path.is_file():
                stale = src_path.stat().st_mtime > out_path.stat().st_mtime
        modules_out.append(
            {
                "id": spec.id,
                "source": str(spec.source),
                "source_exists": src_path.is_file(),
                "origin_va": f"0x{spec.origin_va:08x}",
                "end_va": f"0x{spec.end_va:08x}",
                "max_size_bytes": spec.max_size,
                "fill_pattern": spec.fill_pattern,
                "trim_mode": spec.trim_mode,
                "output_path": str(spec.output_path),
                "archive_name": spec.archive_name,
                "exists": exists,
                "stale": stale,
                "size_bytes": size_bytes,
                "optional": spec.optional,
                "description": spec.description,
            }
        )
    mfd1_path = root / DEFAULT_STAGE1_MFD1
    stage1_bin = root / DEFAULT_STAGE1_BIN
    mfd1_exists = mfd1_path.is_file()
    mfd1_stale = (
        mfd1_exists
        and stage1_bin.is_file()
        and stage1_bin.stat().st_mtime > mfd1_path.stat().st_mtime
    )
    return {
        "module_count": len(modules_out),
        "default_config_toml": str(resolve_default_config_toml(root).relative_to(root))
        if resolve_default_config_toml(root).is_relative_to(root)
        else str(resolve_default_config_toml(root)),
        "mfd1_container": {
            "output_path": str(DEFAULT_STAGE1_MFD1),
            "archive_name": DEFAULT_STAGE1_MFD1.name,
            "exists": mfd1_exists,
            "stale": mfd1_stale,
            "size_bytes": mfd1_path.stat().st_size if mfd1_exists else None,
        },
        "modules": modules_out,
    }


# ---------------------------------------------------------------------------
# Ghidra detection, project bootstrap, and incremental assembly
# ---------------------------------------------------------------------------


def _homebrew_prefix(formula: str) -> Path | None:
    brew = shutil.which("brew")
    if not brew:
        return None
    res = subprocess.run([brew, "--prefix", formula], capture_output=True, text=True)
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
    if not (analyze_headless.is_file() and os.access(analyze_headless, os.X_OK) and app_props.is_file()):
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
            cmd = [
                str(root / GHIDRA_HEADLESS_SCRIPT),
                str(proj_dir),
                proj_name,
                "-import",
                str(dummy_bin.resolve()),
                "-processor",
                "SuperH4:LE:32:default",
                "-loader",
                "BinaryLoader",
                "-loader-baseAddr",
                "0x08002000",
                "-noanalysis",
            ]
            res = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
            if res.returncode != 0 or not gpr_path.is_file():
                raise BuildError(
                    f"Failed to bootstrap synthetic Ghidra project (rc={res.returncode}):\n"
                    f"{res.stdout[-2000:]}\n{res.stderr[-2000:]}"
                )
        return gpr_path, proj_name, prog_name
    else:
        proj_name = GHIDRA_PROJECT_NAME
        prog_name = GHIDRA_PROGRAM_NAME
        gpr_path = proj_dir / f"{proj_name}.gpr"
        if gpr_path.is_file():
            return gpr_path, proj_name, prog_name

        candidate_app = app_path
        if candidate_app is None:
            default_app = root / _rel_to_root(DEFAULT_STOCK_BASE)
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

    cmd = [
        str(root / GHIDRA_HEADLESS_SCRIPT),
        str(proj_dir),
        proj_name,
        "-import",
        str(candidate_app.resolve()),
        "-processor",
        "SuperH4:LE:32:default",
        "-loader",
        "BinaryLoader",
        "-loader-baseAddr",
        "0x08002000",
        "-noanalysis",
    ]
    res = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
    if res.returncode != 0 or not gpr_path.is_file():
        raise BuildError(
            f"Failed to import {candidate_app} into Ghidra project (rc={res.returncode}):\n"
            f"{res.stdout[-2000:]}\n{res.stderr[-2000:]}"
        )
    return gpr_path, proj_name, prog_name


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
        high_water = 0
        if lst_path is not None and lst_path.is_file():
            for line in lst_path.read_text(encoding="utf-8").splitlines():
                lm = re.match(r"^([0-9a-fA-F]{8})\s+([0-9a-fA-F]+)\s", line)
                if lm:
                    addr = int(lm.group(1), 16)
                    nbytes = len(lm.group(2)) // 2
                    rel_end = addr - spec.origin_va + nbytes
                    if rel_end > high_water:
                        high_water = rel_end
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

    if not force and out_path.is_file() and out_path.stat().st_mtime >= src_path.stat().st_mtime:
        existing = out_path.read_bytes()
        return {
            "id": spec.id,
            "action": "skipped_up_to_date",
            "output_path": str(spec.output_path),
            "size_bytes": len(existing),
            "sha256": sha256_bytes(existing),
        }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    raw_path = out_path.with_suffix(".raw.bin") if spec.trim_mode != "fixed" else out_path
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
    res = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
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


def assemble_all(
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
    proj_name = GHIDRA_SYNTHETIC_PROJECT_NAME if synthetic_project else GHIDRA_PROJECT_NAME
    prog_name = GHIDRA_SYNTHETIC_PROGRAM_NAME if synthetic_project else GHIDRA_PROGRAM_NAME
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


# ---------------------------------------------------------------------------
# Prebuilt blobs packaging (--package-blobs) & verified consumption (--blobs-dir)
# ---------------------------------------------------------------------------


def package_blobs(
    out_zip: Path,
    *,
    include_carplay: bool = False,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Package all compiled SH-4 blobs + MFD1 + SHA-256 MANIFEST.json into a zip."""
    entries: list[tuple[str, str, Path, Path]] = []
    for spec in iter_modules(include_carplay=include_carplay):
        entries.append((spec.id, spec.archive_name, spec.output_path, root / spec.output_path))
    entries.append(
        ("mfd1", DEFAULT_STAGE1_MFD1.name, DEFAULT_STAGE1_MFD1, root / DEFAULT_STAGE1_MFD1)
    )

    missing = [str(rel) for _mid, _arch, rel, full in entries if not full.is_file()]
    if missing:
        raise BuildError(
            "Cannot package blobs; missing compiled artifacts:\n  - "
            + "\n  - ".join(missing)
            + "\nRun `uv run python tools/build_firmware.py --assemble` first."
        )

    manifest_files: dict[str, dict[str, Any]] = {}
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for mod_id, archive_name, rel_path, full_path in entries:
            data = full_path.read_bytes()
            manifest_files[archive_name] = {
                "id": mod_id,
                "target_path": rel_path.as_posix(),
                "size_bytes": len(data),
                "sha256": sha256_bytes(data),
            }
            info = zipfile.ZipInfo(archive_name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)

        manifest = {
            "schema_version": BLOBS_MANIFEST_SCHEMA_VERSION,
            "include_carplay": include_carplay,
            "files": manifest_files,
        }
        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        minfo = zipfile.ZipInfo(BLOBS_MANIFEST_NAME, date_time=(2026, 1, 1, 0, 0, 0))
        minfo.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(minfo, manifest_bytes)

    return {
        "zip_path": str(out_zip),
        "zip_size_bytes": out_zip.stat().st_size,
        "zip_sha256": sha256_file(out_zip),
        "file_count": len(manifest_files),
        "manifest": manifest,
    }


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            member_path = (dest_resolved / member.filename).resolve()
            if not member_path.is_relative_to(dest_resolved):
                raise BuildError(f"Unsafe zip entry path traversal: {member.filename!r}")
        zf.extractall(dest_resolved)


def verify_blobs_manifest(blobs_dir: Path) -> dict[str, Any] | None:
    """Verify MANIFEST.json SHA-256 and sizes when present in blobs_dir."""
    manifest_path = blobs_dir / BLOBS_MANIFEST_NAME
    if not manifest_path.is_file():
        return None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BuildError(f"Invalid {BLOBS_MANIFEST_NAME} in {blobs_dir}: {exc}") from exc

    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        raise BuildError(f"{BLOBS_MANIFEST_NAME} has no valid 'files' mapping")

    dir_resolved = blobs_dir.resolve()
    for archive_name, meta in sorted(files.items()):
        if not isinstance(meta, dict):
            raise BuildError(f"Invalid manifest entry for {archive_name!r}")
        file_path = (dir_resolved / archive_name).resolve()
        if not file_path.is_relative_to(dir_resolved):
            raise BuildError(f"Unsafe path in {BLOBS_MANIFEST_NAME}: {archive_name!r}")
        if not file_path.is_file():
            raise BuildError(f"Blob listed in {BLOBS_MANIFEST_NAME} is missing: {archive_name}")
        data = file_path.read_bytes()
        expected_size = meta.get("size_bytes")
        if expected_size is not None and len(data) != int(expected_size):
            raise BuildError(
                f"Blob size mismatch for {archive_name}: got {len(data)}, expected {expected_size}"
            )
        expected_sha = str(meta.get("sha256", "")).lower()
        actual_sha = sha256_bytes(data)
        if not expected_sha or actual_sha != expected_sha:
            raise BuildError(
                f"Blob SHA-256 mismatch for {archive_name}: got {actual_sha}, expected {expected_sha}"
            )
    return manifest


class ResolvedBlobs:
    """Resolved paths to compiled SH-4 blobs and MFD1 (either from work/ or --blobs-dir)."""

    def __init__(
        self,
        *,
        base_dir: Path | None,
        root: Path = ROOT,
        manifest: dict[str, Any] | None = None,
    ) -> None:
        self.base_dir = base_dir
        self.root = root
        self.manifest = manifest

    def path_for(self, artifact_id: str) -> Path:
        if artifact_id == "mfd1":
            rel_path = DEFAULT_STAGE1_MFD1
            archive_name = DEFAULT_STAGE1_MFD1.name
        else:
            spec = module_by_id(artifact_id, include_carplay=True)
            rel_path = spec.output_path
            archive_name = spec.archive_name

        if self.base_dir is None:
            return self.root / rel_path

        direct = self.base_dir / archive_name
        if direct.is_file():
            return direct
        mirrored = self.base_dir / rel_path
        if mirrored.is_file():
            return mirrored
        return direct

    def missing_ids(self, artifact_ids: tuple[str, ...]) -> list[str]:
        return [aid for aid in artifact_ids if not self.path_for(aid).is_file()]


@contextmanager
def resolved_blobs_context(
    blobs_dir: Path | None = None,
    *,
    root: Path = ROOT,
) -> Iterator[ResolvedBlobs]:
    """Yield a verified ResolvedBlobs view, transparently extracting zip archives."""
    if blobs_dir is None:
        yield ResolvedBlobs(base_dir=None, root=root)
        return

    src = Path(blobs_dir)
    if not src.exists():
        raise BuildError(f"Blobs source does not exist: {src}")

    if src.is_file():
        if not zipfile.is_zipfile(src):
            raise BuildError(f"Blobs file is not a valid zip archive: {src}")
        with tempfile.TemporaryDirectory(prefix="08it-blobs-") as tmp_str:
            tmp_dir = Path(tmp_str)
            _safe_extract_zip(src, tmp_dir)
            manifest = verify_blobs_manifest(tmp_dir)
            yield ResolvedBlobs(base_dir=tmp_dir, root=root, manifest=manifest)
            return

    if src.is_dir():
        manifest = verify_blobs_manifest(src)
        yield ResolvedBlobs(base_dir=src, root=root, manifest=manifest)
        return

    raise BuildError(f"Unsupported blobs source: {src}")


# ---------------------------------------------------------------------------
# Full firmware build (--build) & standalone USB config (--config-only)
# ---------------------------------------------------------------------------


def build_firmware(
    *,
    app_path: Path,
    config_path: Path | None = None,
    output_dir: Path = DEFAULT_BUILD_OUTPUT,
    blobs_dir: Path | None = None,
    full_en: bool = True,
    verify_qemu: bool = False,
    qemu_executable: str = "qemu-system-sh4",
    root: Path = ROOT,
) -> dict[str, Any]:
    """Compose persistent APP0001 + USB PLD tree without requiring X2ED2001 or Ghidra."""
    if not app_path.is_file():
        raise BuildError(f"Source APP.BIN not found: {app_path}")
    cfg_path = config_path if config_path is not None else resolve_default_config_toml(root)
    if not cfg_path.is_file():
        raise BuildError(f"Config TOML not found: {cfg_path}")

    with resolved_blobs_context(blobs_dir, root=root) as blobs:
        required = (*BUILD_REQUIRED_IDS, "mfd1")
        missing = blobs.missing_ids(required)
        if missing:
            missing_paths = [f"{mid} ({blobs.path_for(mid)})" for mid in missing]
            raise BuildError(
                "Missing required compiled SH-4 blobs:\n  - "
                + "\n  - ".join(missing_paths)
                + "\nPass --blobs-dir <dir-or-zip> with prebuilt blobs, or run "
                "`uv run python tools/build_firmware.py --assemble --app <APP.BIN>`."
            )

        saved_defaults = {
            "DEFAULT_TOML_COMPILER_BIN": _bundle.DEFAULT_TOML_COMPILER_BIN,
            "DEFAULT_MFD_UI_BIN": _bundle.DEFAULT_MFD_UI_BIN,
            "DEFAULT_PHASE_C_BIN": _bundle.DEFAULT_PHASE_C_BIN,
            "DEFAULT_ECU_CTRL_BIN": _bundle.DEFAULT_ECU_CTRL_BIN,
            "DEFAULT_MFD_MON_BIN": _bundle.DEFAULT_MFD_MON_BIN,
            "DEFAULT_CARPLAY_BIN": _bundle.DEFAULT_CARPLAY_BIN,
        }
        try:
            _bundle.DEFAULT_TOML_COMPILER_BIN = blobs.path_for("toml_compiler")
            _bundle.DEFAULT_MFD_UI_BIN = blobs.path_for("mfd_ui")
            _bundle.DEFAULT_PHASE_C_BIN = blobs.path_for("mfd_log")
            _bundle.DEFAULT_ECU_CTRL_BIN = blobs.path_for("ecu_ctrl")
            _bundle.DEFAULT_MFD_MON_BIN = blobs.path_for("mfd_mon")
            _bundle.DEFAULT_CARPLAY_BIN = blobs.path_for("carplay_streamer")

            app_bytes, bundle_meta = compose_persistent_app(
                x2j_path=app_path,
                x2e_path=None,
                autoload_bin_path=blobs.path_for("autoload"),
                mfd1_path=blobs.path_for("mfd1"),
                v6_code_path=blobs.path_for("mfdm_v6"),
                config_toml_path=cfg_path,
                full_en=full_en,
            )

            qemu_report: dict[str, Any] | None = None
            if verify_qemu:
                qemu_report = verify_persistent_bundle_in_qemu(
                    app_bytes,
                    config_toml_path=cfg_path,
                    qemu_executable=qemu_executable,
                )
        finally:
            for attr, prev in saved_defaults.items():
                setattr(_bundle, attr, prev)

    output_dir.mkdir(parents=True, exist_ok=True)
    app_out = output_dir / "APP0001"
    app_out.write_bytes(app_bytes)
    usb_tree_dir = output_dir / "usb-update"
    pld_files = emit_pld_tree(usb_tree_dir, app_bytes)

    trailing_word = struct.unpack_from("<I", app_bytes, len(app_bytes) - 4)[0]
    summary: dict[str, Any] = {
        "source_app": str(app_path),
        "config_toml": str(cfg_path),
        "full_en": full_en,
        "blobs_source": str(blobs_dir) if blobs_dir is not None else "work/",
        "output_app": str(app_out),
        "usb_update_dir": str(usb_tree_dir),
        "usb_update_files": pld_files,
        "size_bytes": len(app_bytes),
        "sha256": sha256_bytes(app_bytes),
        "crc32": f"0x{crc32_u32(app_bytes):08x}",
        "trailing_checksum": f"0x{trailing_word:08x}",
        "trailing_checksum_valid": bool(
            bundle_meta["trailing_checksum"]["valid_as_complete_descriptor_region"]
        ),
        "bundle": bundle_meta,
    }
    if qemu_report is not None:
        summary["qemu_verification"] = qemu_report
    return summary


def build_config_only(
    *,
    config_path: Path | None = None,
    output_path: Path,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Compile a standalone USB hot-reloadable binary config (/MFD/config.bin)."""
    cfg_path = config_path if config_path is not None else resolve_default_config_toml(root)
    if not cfg_path.is_file():
        raise BuildError(f"Config TOML not found: {cfg_path}")
    compiled = compile_mfd_config_toml(cfg_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(compiled.binary)
    return {
        "config_toml": str(cfg_path),
        "output_path": str(output_path),
        "size_bytes": len(compiled.binary),
        "sha256": sha256_bytes(compiled.binary),
        "crc32": f"0x{crc32_u32(compiled.binary):08x}",
        "can_ids": [f"0x{cid:03x}" for cid in compiled.can_ids],
        "descriptor_count": len(compiled.descriptors),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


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


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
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
        else:
            parser.error("No action selected")
    except BuildError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

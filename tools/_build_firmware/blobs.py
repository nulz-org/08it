"""Prebuilt SH-4 blobs packaging, verification, firmware composition, and config compile."""

from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import struct
import tempfile
from typing import TYPE_CHECKING, Any
import zipfile

from tools import app_mfd_persistent_bundle as _bundle
from tools._build_firmware.bot_usb import emit_bot_usb_tree
from tools._build_firmware.manifest import (
    BLOBS_MANIFEST_NAME,
    BLOBS_MANIFEST_SCHEMA_VERSION,
    BUILD_REQUIRED_IDS,
    DEFAULT_BUILD_OUTPUT,
    ROOT,
    BuildError,
    crc32_u32,
    iter_modules,
    module_by_id,
    resolve_default_config_toml,
    sha256_bytes,
    sha256_file,
)
from tools.app_mfd_persistent_bundle import (
    compose_persistent_app,
    emit_pld_tree,
    verify_persistent_bundle_in_qemu,
)
from tools.app_mfd_stage1 import DEFAULT_STAGE1_MFD1
from tools.mfd_config import compile_mfd_config_toml

if TYPE_CHECKING:
    from collections.abc import Generator


def package_blobs(
    out_zip: Path,
    *,
    include_carplay: bool = False,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Package all compiled SH-4 blobs + MFD1 + SHA-256 MANIFEST.json into a zip."""
    entries: list[tuple[str, str, Path, Path]] = [
        (spec.id, spec.archive_name, spec.output_path, root / spec.output_path)
        for spec in iter_modules(include_carplay=include_carplay)
    ]
    entries.append(
        (
            "mfd1",
            DEFAULT_STAGE1_MFD1.name,
            DEFAULT_STAGE1_MFD1,
            root / DEFAULT_STAGE1_MFD1,
        )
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
        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(
            "utf-8"
        )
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
                raise BuildError(
                    f"Unsafe zip entry path traversal: {member.filename!r}"
                )
        zf.extractall(dest_resolved)


def verify_blobs_manifest(blobs_dir: Path) -> dict[str, Any] | None:
    """Verify MANIFEST.json SHA-256 and sizes when present in blobs_dir."""
    manifest_path = blobs_dir / BLOBS_MANIFEST_NAME
    if not manifest_path.is_file():
        return None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BuildError(
            f"Invalid {BLOBS_MANIFEST_NAME} in {blobs_dir}: {exc}"
        ) from exc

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
            raise BuildError(
                f"Blob listed in {BLOBS_MANIFEST_NAME} is missing: {archive_name}"
            )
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
) -> Generator[ResolvedBlobs, None, None]:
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


def build_firmware(  # noqa: PLR0913
    *,
    app_path: Path,
    config_path: Path | None = None,
    output_dir: Path = DEFAULT_BUILD_OUTPUT,
    blobs_dir: Path | None = None,
    full_en: bool = True,
    bypass_mfd_vehicle_type_gate: bool = True,
    emit_bot_usb: bool = False,
    verify_qemu: bool = False,
    qemu_executable: str = "qemu-system-sh4",
    root: Path = ROOT,
) -> dict[str, Any]:
    """Compose persistent APP0001 + USB PLD tree without requiring X2ED2001 or Ghidra."""
    if not app_path.is_file():
        raise BuildError(f"Source APP.BIN not found: {app_path}")
    cfg_path = (
        config_path if config_path is not None else resolve_default_config_toml(root)
    )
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
                bypass_mfd_vehicle_type_gate=bypass_mfd_vehicle_type_gate,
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
        "bypass_mfd_vehicle_type_gate": bypass_mfd_vehicle_type_gate,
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
    if emit_bot_usb:
        stock_bytes = app_path.read_bytes()
        summary["bot_usb_install"] = emit_bot_usb_tree(
            output_dir / "bot-usb-install",
            app_bytes,
            role="install",
        )
        summary["bot_usb_rollback"] = emit_bot_usb_tree(
            output_dir / "bot-usb-rollback",
            stock_bytes,
            role="rollback",
            expected_family=summary["bot_usb_install"]["family"],
        )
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
    cfg_path = (
        config_path if config_path is not None else resolve_default_config_toml(root)
    )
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

"""Cold-boot BOT FAT32 USB packaging, validation, rollback, and volume staging."""

from __future__ import annotations

import array as _array
import contextlib
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
from typing import Any

from tools._build_firmware.manifest import BuildError, crc32_u32, sha256_bytes

BOT_USB_APP_MIN_SIZE = 0x80
BOT_USB_APP_MAX_SIZE = 0x03FFE000
BOT_USB_APP_ENTRY_MIN = 0x08002000
BOT_USB_APP_ENTRY_MAX = 0x0BFE0000
BOT_USB_APP_BSS_END_MAX = 0x14ADFFFF
BOT_USB_DEFAULT_FILENAME = "APP0001"
BOT_USB_FORBIDDEN_COMPONENTS = frozenset(
    {"BOT", "SKIN", "DSP", "LANG", "XTP", "ECU_UP", "CNFTBL"}
)
BOT_USB_PLD_CONFLICT_NAMES = frozenset({"MMAIN001.DAT", "ZZPROG"})
_FAMILY_RE = re.compile(r"^X[1-9][A-Z]$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_OS_VOLUME_IGNORE_NAMES = frozenset(
    {
        ".Spotlight-V100",
        ".TemporaryItems",
        ".Trashes",
        ".fseventsd",
        ".VolumeIcon.icns",
        ".DS_Store",
        "System Volume Information",
        "$RECYCLE.BIN",
    }
)


def _sorted_names(directory: Path) -> list[str]:
    return sorted(child.name for child in directory.iterdir())


def _compute_eac_sum(data: bytes) -> int:
    words = _array.array("I")
    words.frombytes(data[4 : len(data) - 4])
    if sys.byteorder != "little":
        words.byteswap()
    total = sum(words)
    while total > 0xFFFFFFFF:
        total = (total & 0xFFFFFFFF) + (total >> 32)
    return int(total)


def _validate_app_family(app_bytes: bytes, expected_family: str | None) -> str:
    if len(app_bytes) < 0x170:
        raise BuildError(
            f"APP.BIN size {len(app_bytes)} B is too small to carry family/version metadata"
        )
    raw_family = app_bytes[0x110:0x113]
    try:
        family = raw_family.decode("ascii")
    except UnicodeDecodeError as exc:
        raise BuildError(
            f"Non-ASCII APP.BIN family bytes at 0x110: {raw_family!r}"
        ) from exc
    if not _FAMILY_RE.fullmatch(family):
        raise BuildError(f"Invalid APP.BIN family at 0x110: {family!r}")
    if expected_family is not None:
        norm_expected = expected_family.strip().upper()
        if family != norm_expected:
            raise BuildError(
                f"APP.BIN family mismatch: image has {family!r}, expected {norm_expected!r}"
            )
    return family


def validate_cold_boot_usb_app(
    app_bytes: bytes,
    *,
    expected_family: str | None = None,
) -> dict[str, Any]:
    """Validate an APP.BIN payload against the BOT cold-boot USB installer contract."""
    size = len(app_bytes)
    if size < BOT_USB_APP_MIN_SIZE or size > BOT_USB_APP_MAX_SIZE:
        raise BuildError(
            f"APP.BIN size {size} B is outside BOT cold-boot USB bounds "
            f"[{BOT_USB_APP_MIN_SIZE}, {BOT_USB_APP_MAX_SIZE}]"
        )
    if size % 4 != 0:
        raise BuildError(f"APP.BIN size {size} B is not 4-byte aligned")

    w0, entry, w2, w3 = struct.unpack_from("<4I", app_bytes, 0x00)
    if (
        w0 != 0xFFFFFFFF
        or not (BOT_USB_APP_ENTRY_MIN <= entry <= BOT_USB_APP_ENTRY_MAX)
        or w2 != 0
        or w3 != 0xFFFFFFFF
    ):
        raise BuildError(
            f"Invalid APP.BIN header words: w0=0x{w0:08x}, entry=0x{entry:08x}, "
            f"w2=0x{w2:08x}, w3=0x{w3:08x}"
        )

    text_start, text_end, data_start, data_end, bss_start, bss_end = struct.unpack_from(
        "<6I", app_bytes, 0x10
    )
    if not (
        text_start >= BOT_USB_APP_ENTRY_MIN
        and text_end <= data_start
        and data_end <= bss_start
        and bss_end <= BOT_USB_APP_BSS_END_MAX
    ):
        raise BuildError(
            f"Invalid APP.BIN section table: text=[0x{text_start:08x}, 0x{text_end:08x}), "
            f"data=[0x{data_start:08x}, 0x{data_end:08x}), "
            f"bss=[0x{bss_start:08x}, 0x{bss_end:08x})"
        )

    body_sum = _compute_eac_sum(app_bytes)
    trailing = struct.unpack_from("<I", app_bytes, size - 4)[0]
    if ((body_sum + trailing) & 0xFFFFFFFF) != 0:
        raise BuildError(
            f"Invalid APP.BIN end-around-carry checksum: body=0x{body_sum:08x}, "
            f"trailing=0x{trailing:08x}"
        )

    family = _validate_app_family(app_bytes, expected_family)
    version = (
        app_bytes[0x160:0x170].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    )
    return {
        "family": family,
        "version": version,
        "size_bytes": size,
        "entry_va": f"0x{entry:08x}",
        "sha256": sha256_bytes(app_bytes),
        "crc32": f"0x{crc32_u32(app_bytes):08x}",
        "body_eac_sum": f"0x{body_sum:08x}",
        "trailing_checksum": f"0x{trailing:08x}",
        "eac_valid": True,
    }


def _validate_filename(filename: str) -> str:
    if not _SAFE_FILENAME_RE.fullmatch(filename):
        raise BuildError(
            f"Invalid BOT USB APP filename {filename!r}: must be a plain visible filename"
        )
    return filename


def _check_no_pld_tree_conflict(target_dir: Path) -> None:
    if not target_dir.exists():
        return
    entries = {p.name.upper() for p in target_dir.iterdir()}
    conflicts = sorted(entries & BOT_USB_PLD_CONFLICT_NAMES)
    if conflicts:
        raise BuildError(
            f"Refusing to mix cold-boot BOT USB tree with runtime PLD files "
            f"({', '.join(conflicts)}) in {target_dir}"
        )


def _write_receipt_alongside(tree_dir: Path, payload: dict[str, Any]) -> Path:
    receipt_path = tree_dir.with_name(tree_dir.name + ".sha256.json")
    receipt_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return receipt_path


def _is_ignored_volume_entry(name: str, *, allow_foreign_top_level: bool) -> bool:
    return allow_foreign_top_level and (
        name in _OS_VOLUME_IGNORE_NAMES or name.startswith("._")
    )


def _check_top_level_entries(
    tree_dir: Path,
    *,
    expected_family: str | None,
    allow_foreign_top_level: bool,
) -> tuple[str, str]:
    top_names = _sorted_names(tree_dir)
    conflicts = [n for n in top_names if n.upper() in BOT_USB_PLD_CONFLICT_NAMES]
    if conflicts:
        raise BuildError(
            f"Cold-boot BOT USB tree contains conflicting runtime PLD entry: {conflicts[0]!r}"
        )

    family_dirs: list[tuple[str, str]] = []
    unexpected_entries: list[str] = []
    for name in top_names:
        if _is_ignored_volume_entry(
            name, allow_foreign_top_level=allow_foreign_top_level
        ):
            continue
        path = tree_dir / name
        match_name = name.upper() if allow_foreign_top_level else name
        if _FAMILY_RE.fullmatch(match_name):
            if path.is_symlink() or not path.is_dir():
                raise BuildError(
                    f"BOT USB family entry must be a regular directory: {path}"
                )
            family_dirs.append((match_name, name))
        elif name.startswith(".") or not allow_foreign_top_level:
            unexpected_entries.append(name)

    if unexpected_entries:
        raise BuildError(
            f"Unexpected entries at root of BOT USB tree {tree_dir}: "
            f"{', '.join(unexpected_entries)}"
        )
    if len(family_dirs) != 1:
        found = [raw for _norm, raw in family_dirs]
        raise BuildError(
            f"Expected exactly one 08IT family directory in {tree_dir}, found {found}"
        )
    family_norm, family_entry = family_dirs[0]
    if expected_family is not None and family_norm != expected_family.strip().upper():
        raise BuildError(
            f"BOT USB family directory mismatch: found {family_norm!r}, "
            f"expected {expected_family.strip().upper()!r}"
        )
    return family_norm, family_entry


def _validate_family_dir_entries(
    family_dir: Path,
    *,
    case_insensitive: bool = False,
    require_app_dir: bool = True,
) -> Path | None:
    if family_dir.is_symlink() or not family_dir.is_dir():
        raise BuildError(
            f"BOT USB family entry must be a regular directory: {family_dir}"
        )

    app_entries: list[str] = []
    for entry in _sorted_names(family_dir):
        if entry.startswith("."):
            raise BuildError(
                f"Hidden/AppleDouble entry forbidden inside {family_dir}: {entry!r}"
            )
        if entry.upper() in BOT_USB_FORBIDDEN_COMPONENTS:
            raise BuildError(
                f"Forbidden BOT component directory/file inside {family_dir}: {entry!r} "
                "(only APP/ is allowed for safe APP-only cold-boot installation)"
            )
        is_app = (entry.upper() == "APP") if case_insensitive else (entry == "APP")
        if not is_app:
            raise BuildError(
                f"Unexpected entry inside {family_dir}: {entry!r} (only 'APP' is allowed)"
            )
        app_path = family_dir / entry
        if app_path.is_symlink() or not app_path.is_dir():
            raise BuildError(
                f"BOT USB APP entry must be a regular directory: {app_path}"
            )
        app_entries.append(entry)

    if len(app_entries) > 1:
        raise BuildError(f"Multiple APP directories inside {family_dir}: {app_entries}")
    if not app_entries:
        if require_app_dir:
            raise BuildError(f"Missing required directory: {family_dir / 'APP'}")
        return None
    return family_dir / app_entries[0]


def verify_bot_usb_tree(
    tree_dir: Path,
    *,
    expected_family: str | None = None,
    expected_sha256: str | None = None,
    allow_foreign_top_level: bool = False,
) -> dict[str, Any]:
    """Verify a prepared cold-boot BOT USB directory or mounted FAT32 volume."""
    if not tree_dir.is_dir():
        raise BuildError(f"BOT USB directory does not exist: {tree_dir}")

    family_norm, family_entry = _check_top_level_entries(
        tree_dir,
        expected_family=expected_family,
        allow_foreign_top_level=allow_foreign_top_level,
    )
    app_dir = _validate_family_dir_entries(
        tree_dir / family_entry,
        case_insensitive=allow_foreign_top_level,
        require_app_dir=True,
    )
    assert app_dir is not None
    app_entries = _sorted_names(app_dir)
    hidden = [name for name in app_entries if name.startswith(".")]
    if hidden:
        raise BuildError(
            f"Hidden/AppleDouble files in {app_dir} break BOT usb_first_regular_file: "
            f"{', '.join(hidden)}"
        )
    if len(app_entries) != 1:
        raise BuildError(
            f"Expected exactly one APP binary in {app_dir}, found {len(app_entries)}: "
            f"{app_entries}"
        )

    app_file = app_dir / app_entries[0]
    if app_file.is_symlink() or not app_file.is_file():
        raise BuildError(f"BOT USB APP target must be a regular file: {app_file}")

    app_bytes = app_file.read_bytes()
    app_info = validate_cold_boot_usb_app(app_bytes, expected_family=family_norm)
    if expected_sha256 is not None and app_info["sha256"] != expected_sha256.lower():
        raise BuildError(
            f"BOT USB readback SHA-256 mismatch for {app_file}: "
            f"got {app_info['sha256']}, expected {expected_sha256.lower()}"
        )

    return {
        "tree_dir": str(tree_dir),
        "family": family_norm,
        "app_relpath": f"{family_entry}/{app_dir.name}/{app_file.name}",
        "app_path": str(app_file),
        "verified": True,
        "app": app_info,
    }


def emit_bot_usb_tree(
    out_dir: Path,
    app_bytes: bytes,
    *,
    role: str = "install",
    expected_family: str | None = None,
    filename: str = BOT_USB_DEFAULT_FILENAME,
) -> dict[str, Any]:
    """Emit a verified cold-boot BOT USB tree (<out_dir>/<FAMILY>/APP/<filename>)."""
    safe_name = _validate_filename(filename)
    app_info = validate_cold_boot_usb_app(app_bytes, expected_family=expected_family)
    family = str(app_info["family"])

    _check_no_pld_tree_conflict(out_dir)
    if out_dir.exists():
        for existing in list(out_dir.iterdir()):
            if existing.is_dir() and not existing.is_symlink():
                shutil.rmtree(existing)
            else:
                existing.unlink()
    app_dir = out_dir / family / "APP"
    app_dir.mkdir(parents=True, exist_ok=True)
    app_file = app_dir / safe_name
    with app_file.open("wb") as handle:
        handle.write(app_bytes)
        handle.flush()
        os.fsync(handle.fileno())

    verified = verify_bot_usb_tree(
        out_dir,
        expected_family=family,
        expected_sha256=str(app_info["sha256"]),
    )
    receipt_payload = {
        "role": role,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "tree_dir": str(out_dir),
        "family": family,
        "app_relpath": verified["app_relpath"],
        "app": app_info,
        "safety_notes": [
            "Copy only the family directory (<FAMILY>/APP/APP0001) to the root of a FAT32 USB drive.",
            "Do not add BOT/ or SKIN/ directories and do not allow macOS AppleDouble (._*) files inside <FAMILY>/APP/.",
            "Cold-boot deletes any /dev1/ subdirectory other than <FAMILY> and wipes /dev1/<FAMILY>/APP before checking APP0001, then halts; unplug USB and cycle IGN.",
        ],
    }
    receipt_path = _write_receipt_alongside(out_dir, receipt_payload)
    return {
        "role": role,
        "tree_dir": str(out_dir),
        "receipt_path": str(receipt_path),
        "family": family,
        "app_relpath": verified["app_relpath"],
        "app_path": str(app_file),
        "sha256": app_info["sha256"],
        "crc32": app_info["crc32"],
        "size_bytes": app_info["size_bytes"],
        "version": app_info["version"],
    }


def _check_usb_root_entry(usb_mount: Path, name: str, family: str) -> Path | None:
    upper = name.upper()
    if upper in BOT_USB_PLD_CONFLICT_NAMES:
        raise BuildError(
            f"USB volume {usb_mount} contains runtime PLD file/dir {name!r}; "
            "use a dedicated FAT32 USB drive for cold-boot BOT installation"
        )
    if _is_ignored_volume_entry(name, allow_foreign_top_level=True):
        return None
    if name.startswith("."):
        raise BuildError(
            f"Unexpected hidden entry at root of USB volume {usb_mount}: {name!r}"
        )
    if not _FAMILY_RE.fullmatch(upper):
        return None
    entry_path = usb_mount / name
    if upper != family:
        raise BuildError(
            f"USB volume {usb_mount} contains a different family directory "
            f"{name!r} (expected only {family!r})"
        )
    if entry_path.is_symlink() or not entry_path.is_dir():
        raise BuildError(f"USB volume entry {entry_path} must be a regular directory")
    return entry_path


def _preflight_usb_volume(usb_mount: Path, family: str) -> tuple[Path, Path]:
    """Validate target USB mount completely before dry-run or any write."""
    if not usb_mount.is_dir():
        raise BuildError(
            f"USB mount path does not exist or is not a directory: {usb_mount}"
        )

    matched_family_dirs = [
        entry_path
        for name in _sorted_names(usb_mount)
        if (entry_path := _check_usb_root_entry(usb_mount, name, family)) is not None
    ]
    if len(matched_family_dirs) > 1:
        raise BuildError(
            f"Multiple family directories matching {family!r} on {usb_mount}: "
            f"{[p.name for p in matched_family_dirs]}"
        )

    dst_family_dir = (
        matched_family_dirs[0] if matched_family_dirs else (usb_mount / family)
    )
    if dst_family_dir.exists():
        existing_app_dir = _validate_family_dir_entries(
            dst_family_dir,
            case_insensitive=True,
            require_app_dir=False,
        )
        dst_app_dir = (
            existing_app_dir
            if existing_app_dir is not None
            else (dst_family_dir / "APP")
        )
    else:
        dst_app_dir = dst_family_dir / "APP"
    return dst_family_dir, dst_app_dir


def _prune_appledouble(directory: Path) -> list[str]:
    removed: list[str] = []
    if not directory.is_dir():
        return removed
    for name in _sorted_names(directory):
        if name.startswith("._") or name == ".DS_Store":
            target = directory / name
            if target.is_file() and not target.is_symlink():
                target.unlink()
                removed.append(str(target))
    return removed


def _prune_root_appledouble(
    usb_mount: Path, *, family: str, tmp_name: str
) -> list[str]:
    targets = {f"._{family.upper()}", f"._{tmp_name.upper()}"}
    removed: list[str] = []
    if not usb_mount.is_dir():
        return removed
    for name in _sorted_names(usb_mount):
        if name.upper() in targets:
            target = usb_mount / name
            if target.is_file() and not target.is_symlink():
                target.unlink()
                removed.append(str(target))
    return removed


def _clear_directory_contents(directory: Path) -> None:
    for existing in list(directory.iterdir()):
        if existing.is_dir() and not existing.is_symlink():
            shutil.rmtree(existing)
        else:
            existing.unlink()


def _write_and_verify_temp_stage(
    tmp_file: Path,
    app_bytes: bytes,
    *,
    family: str,
    expected_sha: str,
) -> None:
    with tmp_file.open("wb") as handle:
        handle.write(app_bytes)
        handle.flush()
        os.fsync(handle.fileno())

    staged_bytes = tmp_file.read_bytes()
    staged_info = validate_cold_boot_usb_app(staged_bytes, expected_family=family)
    if staged_info["sha256"] != expected_sha:
        raise BuildError(
            f"Staged temp file readback SHA-256 mismatch for {tmp_file}: "
            f"got {staged_info['sha256']}, expected {expected_sha}"
        )


def stage_bot_usb_to_volume(
    tree_dir: Path,
    usb_mount: Path,
    *,
    expected_family: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Copy a verified cold-boot BOT USB tree onto a FAT32 USB mount and verify readback."""
    source_check = verify_bot_usb_tree(tree_dir, expected_family=expected_family)
    family = str(source_check["family"])
    src_file = Path(source_check["app_path"])
    expected_sha = str(source_check["app"]["sha256"])

    dst_family_dir, dst_app_dir = _preflight_usb_volume(usb_mount, family)
    dst_file = dst_app_dir / src_file.name
    if dry_run:
        return {
            "action": "dry_run",
            "source_tree": str(tree_dir),
            "usb_mount": str(usb_mount),
            "family": family,
            "source_file": str(src_file),
            "target_file": str(dst_file),
            "size_bytes": source_check["app"]["size_bytes"],
            "sha256": expected_sha,
            "crc32": source_check["app"]["crc32"],
        }

    app_bytes = src_file.read_bytes()
    tmp_file = usb_mount / f".08it-bot-usb-stage-{os.getpid()}.tmp"
    moved_to_dst = False
    try:
        _write_and_verify_temp_stage(
            tmp_file, app_bytes, family=family, expected_sha=expected_sha
        )
        dst_app_dir.mkdir(parents=True, exist_ok=True)
        _clear_directory_contents(dst_app_dir)
        tmp_file.replace(dst_file)
        moved_to_dst = True

        pruned = (
            _prune_appledouble(dst_app_dir)
            + _prune_appledouble(dst_family_dir)
            + _prune_root_appledouble(usb_mount, family=family, tmp_name=tmp_file.name)
        )
        readback = verify_bot_usb_tree(
            usb_mount,
            expected_family=family,
            expected_sha256=expected_sha,
            allow_foreign_top_level=True,
        )
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_file.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            (usb_mount / f"._{tmp_file.name}").unlink(missing_ok=True)
        if moved_to_dst:
            with contextlib.suppress(OSError):
                dst_file.unlink(missing_ok=True)
        raise

    return {
        "action": "written_and_verified",
        "source_tree": str(tree_dir),
        "usb_mount": str(usb_mount),
        "family": family,
        "target_file": str(dst_file),
        "app_relpath": readback["app_relpath"],
        "size_bytes": readback["app"]["size_bytes"],
        "sha256": readback["app"]["sha256"],
        "crc32": readback["app"]["crc32"],
        "pruned_hidden_files": pruned,
        "next_steps": [
            "Safely eject the FAT32 USB drive before unplugging it from the computer.",
            "With IGN OFF, insert the USB drive into the 08IT USB port and power IGN ON.",
            "Wait at least 3-5 minutes from IGN ON while BOT reads APP0001 into RAM and writes both APP.BIN and APP.BAK to HDD1. BOT draws no progress bar: the boot splash turns black after ~1 minute independently of disk writes, and a USB activity LED (if present) stops once the USB read finishes while HDD1 writes still continue.",
            "After waiting 3-5 minutes total, turn IGN OFF, unplug the USB drive, and turn IGN ON to boot the installed APP.BIN. If power is cut too early, NOR Flash (BOT) is untouched and repeating cold-boot recovers cleanly.",
        ],
    }

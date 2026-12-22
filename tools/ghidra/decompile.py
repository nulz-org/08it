"""On-demand cached decompilation and listings through headless Ghidra.

Verified output files and their cache key replace the accepted cache together.
A failed headless run, SHA-256 mismatch, missing output, or cache promotion
failure preserves the previously accepted cache untouched.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import TYPE_CHECKING

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.memgraph.model import (  # noqa: E402
    DEFAULT_REGISTRY,
    GraphModelError,
    read_registry,
)

if TYPE_CHECKING:
    from collections.abc import Generator

    from tools.memgraph.model import FirmwareImage

HEADLESS_SCRIPT = "tools/ghidra/headless-analyze.sh"
GHIDRA_SCRIPTS_DIR = "tools/ghidra"
DEFAULT_IMAGE_ID = "x2j-app-x2j92044"
DEFAULT_PROJECT_DIR = "work/ghidra-projects"
DEFAULT_CACHE_ROOT = "work/ghidra-cache"
CACHE_SCRIPTS = (
    "ProgramSha256.java",
    "DecompileFunctions.java",
    "DumpFunctions.java",
)


class DecompileError(RuntimeError):
    """A cached decompilation request or primary headless run failed."""

    def __init__(self, message: str, *, code: int = 1) -> None:
        super().__init__(message)
        self.code = code


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _ghidra_pin(root: Path) -> str:
    text = (root / HEADLESS_SCRIPT).read_text(encoding="utf-8")
    found = [
        str(match.group(1))
        for match in re.finditer(r"^GHIDRA_VERSION=([^\s#]+)\s*$", text, re.MULTILINE)
    ]
    if len(found) != 1:
        raise DecompileError(f"{HEADLESS_SCRIPT}: cannot resolve GHIDRA_VERSION")
    return found[0]


def cache_key(
    image_id: str,
    project: str,
    program: str,
    image_sha256: str,
    root: Path = ROOT,
) -> str:
    scripts = {}
    for name in CACHE_SCRIPTS:
        script_path = root / GHIDRA_SCRIPTS_DIR / name
        if not script_path.is_file():
            raise DecompileError(f"missing Ghidra script {script_path}")
        scripts[name] = _sha256_file(script_path)
    payload = {
        "schema_version": 1,
        "image_id": image_id,
        "ghidra_project": project,
        "ghidra_program": program,
        "image_sha256": image_sha256,
        "ghidra_version": _ghidra_pin(root),
        "scripts": scripts,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@contextmanager
def _cache_lock(target: Path) -> Generator[None, None, None]:
    target.parent.mkdir(parents=True, exist_ok=True)
    with (target.parent / f".{target.name}.decompile.lock").open("a") as handle:
        try:
            import fcntl  # noqa: PLC0415
        except ImportError:
            yield
            return
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


@contextmanager
def _primary_result(
    command: list[str], root: Path
) -> Generator[subprocess.CompletedProcess[str], None, None]:
    with tempfile.NamedTemporaryFile(
        prefix="ghidra-decompile-", suffix=".log", mode="w", delete=False
    ) as output:
        log = Path(output.name)
        try:
            result = subprocess.run(  # noqa: S603
                command, cwd=root, capture_output=True, text=True, check=False
            )
        except OSError as error:
            output.write(str(error) + "\n")
            print(f"headless Ghidra log: {log}", file=sys.stderr)
            raise
        output.write(result.stdout + result.stderr)
    try:
        yield result
    except BaseException:
        print(f"headless Ghidra log: {log}", file=sys.stderr)
        raise
    else:
        log.unlink(missing_ok=True)


def valid_output(path: Path, entry: str) -> bool:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return False
    lines = text.splitlines()
    if not lines:
        return False
    header = lines[0]
    return (
        header.startswith("// ")
        and f" @ {entry} size=" in header
        and "// decompile failed:" not in text
    )


def promote_directory(replacement: Path, target: Path) -> None:
    """Atomically replace target with replacement, rolling back if promotion fails."""
    backup: Path | None = None
    if target.exists():
        backup = target.parent / f".{target.name}.backup-{target.stat().st_ino}"
        if backup.exists():
            shutil.rmtree(backup)
        target.rename(backup)
    try:
        replacement.rename(target)
    except BaseException:
        if backup is not None and backup.exists() and not target.exists():
            backup.rename(target)
        raise
    else:
        if backup is not None and backup.exists():
            shutil.rmtree(backup)


def _normalize_addresses(addresses: list[str]) -> tuple[str, ...]:
    values: list[int] = []
    for raw in addresses:
        cleaned = str(raw).strip().lower()
        cleaned = cleaned.removeprefix("0x")
        if not cleaned or not re.fullmatch(r"[0-9a-f]{1,8}", cleaned):
            raise DecompileError(
                f"requested entry must be a 32-bit hexadecimal address: {raw!r}",
                code=2,
            )
        values.append(int(cleaned, 16))
    if not values:
        raise DecompileError("at least one address is required", code=2)
    return tuple(dict.fromkeys(f"{value:08x}" for value in values))


@dataclass(frozen=True)
class _DecompilePaths:
    root: Path
    project_dir: Path | str | None
    outdir: Path | str | None
    registry_path: Path | None


@dataclass(frozen=True)
class _StageContext:
    stage: Path
    image: FirmwareImage
    missing: list[str]
    key: str
    root: Path


def _resolve_decompile_target(
    image_id: str,
    addresses: list[str],
    paths: _DecompilePaths,
) -> tuple[FirmwareImage, tuple[str, ...], Path, Path]:
    root = paths.root
    reg_path = paths.registry_path or (root / DEFAULT_REGISTRY.relative_to(ROOT))
    try:
        images = read_registry(reg_path, root=root)
    except GraphModelError as error:
        raise DecompileError(str(error), code=2) from error
    if image_id not in images:
        raise DecompileError(f"unknown registered image {image_id!r}", code=2)
    image = images[image_id]
    if image.role != "executable":
        raise DecompileError(f"image {image_id!r} is not executable", code=2)

    entries = _normalize_addresses(addresses)
    for entry in entries:
        if not image.contains_address(int(entry, 16)):
            raise DecompileError(
                f"address 0x{entry} lies outside {image_id} runtime mapping",
                code=2,
            )

    proj_dir = (
        Path(paths.project_dir)
        if paths.project_dir is not None
        else (root / DEFAULT_PROJECT_DIR)
    )
    if not proj_dir.is_absolute():
        proj_dir = root / proj_dir
    target = (
        Path(paths.outdir)
        if paths.outdir is not None
        else (root / DEFAULT_CACHE_ROOT / image_id)
    )
    if not target.is_absolute():
        target = root / target
    if target.is_symlink() or (target.exists() and not target.is_dir()):
        raise DecompileError(f"{target}: code cache must be a nonsymlink directory")
    return image, entries, proj_dir, target


def _load_existing_digests(target: Path, key: str) -> tuple[dict[str, str], str | None]:
    try:
        metadata = json.loads(
            (target / ".decompile-files.json").read_text(encoding="utf-8")
        )
        old_key = (target / ".decompile-key").read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        metadata, old_key = {}, None
    if not isinstance(metadata, dict) or metadata.get("schema_version") != 1:
        metadata = {}
    digests = (
        metadata.get("files", {})
        if metadata.get("key") == key and old_key == key
        else {}
    )
    if not isinstance(digests, dict):
        return {}, old_key
    return {str(k): str(v) for k, v in digests.items()}, old_key


def _build_headless_command(
    ctx: _StageContext, proj_dir: Path
) -> tuple[list[str], Path]:
    sha_file = ctx.stage / "program.sha256"
    arguments = ["-postScript", "ProgramSha256.java", str(sha_file)]
    decomp_entries = [
        name[len("decomp_") : -2] for name in ctx.missing if name.startswith("decomp_")
    ]
    listing_entries = [
        name[len("function_") : -4]
        for name in ctx.missing
        if name.startswith("function_")
    ]
    if decomp_entries:
        arguments += [
            "-postScript",
            "DecompileFunctions.java",
            str(ctx.stage),
            *decomp_entries,
        ]
    if listing_entries:
        arguments += [
            "-postScript",
            "DumpFunctions.java",
            str(ctx.stage),
            *listing_entries,
        ]
    command = [
        str(ctx.root / HEADLESS_SCRIPT),
        str(proj_dir),
        ctx.image.ghidra_project,
        "-process",
        ctx.image.ghidra_program,
        "-noanalysis",
        "-readOnly",
        "-scriptPath",
        str(ctx.root / GHIDRA_SCRIPTS_DIR),
        *arguments,
    ]
    return command, sha_file


def _verify_staged_outputs(ctx: _StageContext, sha_file: Path) -> None:
    if not sha_file.is_file():
        raise DecompileError(
            f"program {ctx.image.ghidra_program} produced no SHA-256 receipt"
        )
    recorded_sha = sha_file.read_text(encoding="utf-8").strip().lower()
    if recorded_sha != ctx.image.sha256:
        raise DecompileError(
            f"program {ctx.image.ghidra_program} SHA-256 is {recorded_sha!r}, "
            f"expected {ctx.image.sha256!r}"
        )
    for name in ctx.missing:
        entry = name.split("_", 1)[1].split(".", 1)[0]
        if not valid_output(ctx.stage / name, entry):
            raise DecompileError(f"requested output {name} is absent or unsuccessful")
    if (
        cache_key(
            ctx.image.id,
            ctx.image.ghidra_project,
            ctx.image.ghidra_program,
            ctx.image.sha256,
            root=ctx.root,
        )
        != ctx.key
    ):
        raise DecompileError("primary cache key changed during headless decompilation")


def _stage_and_promote_cache(
    target: Path,
    ctx: _StageContext,
    digests: dict[str, str],
    old_key: str | None,
) -> None:
    replacement = ctx.stage / "cache"
    if target.is_dir():
        shutil.copytree(target, replacement)
    else:
        replacement.mkdir()
    if old_key != ctx.key:
        for pattern in ("decomp_*.c", "function_*.txt"):
            for stale in replacement.glob(pattern):
                stale.unlink()
        digests = {}
    for name in ctx.missing:
        shutil.copy2(ctx.stage / name, replacement / name)
        digests[name] = _sha256_file(ctx.stage / name)
    (replacement / ".decompile-key").write_text(ctx.key + "\n", encoding="utf-8")
    (replacement / ".decompile-files.json").write_text(
        json.dumps(
            {"schema_version": 1, "key": ctx.key, "files": digests},
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    promote_directory(replacement, target)


def decompile(  # noqa: PLR0913
    image_id: str,
    addresses: list[str],
    *,
    project_dir: Path | str | None = None,
    outdir: Path | str | None = None,
    listings: bool = False,
    force: bool = False,
    registry_path: Path | None = None,
    root: Path = ROOT,
) -> list[Path]:
    """Return checked cache paths for the requested addresses."""
    root = Path(root)
    image, entries, proj_dir, target = _resolve_decompile_target(
        image_id,
        addresses,
        _DecompilePaths(
            root=root,
            project_dir=project_dir,
            outdir=outdir,
            registry_path=registry_path,
        ),
    )
    key = cache_key(
        image.id, image.ghidra_project, image.ghidra_program, image.sha256, root=root
    )
    wanted = [
        name
        for entry in entries
        for name in (
            [f"decomp_{entry}.c", f"function_{entry}.txt"]
            if listings
            else [f"decomp_{entry}.c"]
        )
    ]

    with _cache_lock(target):
        digests, old_key = _load_existing_digests(target, key)
        missing = [
            name
            for name in wanted
            if force
            or name not in digests
            or not valid_output(target / name, name.split("_", 1)[1].split(".", 1)[0])
            or _sha256_file(target / name) != digests[name]
        ]
        if not missing:
            return [target / name for name in wanted]

        with tempfile.TemporaryDirectory(
            prefix="ghidra-decompile-stage-", dir=target.parent
        ) as temporary:
            ctx = _StageContext(
                stage=Path(temporary),
                image=image,
                missing=missing,
                key=key,
                root=root,
            )
            command, sha_file = _build_headless_command(ctx, proj_dir)
            with _primary_result(command, root) as result:
                if result.returncode != 0:
                    raise DecompileError(
                        f"headless Ghidra failed: {result.stderr or result.stdout}"
                    )
                _verify_staged_outputs(ctx, sha_file)
                _stage_and_promote_cache(target, ctx, digests, old_key)
        return [target / name for name in wanted]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "-i",
        "--image",
        default=DEFAULT_IMAGE_ID,
        help=f"registered executable image id (default: {DEFAULT_IMAGE_ID})",
    )
    parser.add_argument(
        "--project-dir",
        default=DEFAULT_PROJECT_DIR,
        help=f"Ghidra project directory (default: {DEFAULT_PROJECT_DIR})",
    )
    parser.add_argument("-o", "--outdir", help="override output cache directory")
    parser.add_argument(
        "-l", "--listings", action="store_true", help="also cache instruction listings"
    )
    parser.add_argument(
        "-f", "--force", action="store_true", help="rebuild requested cache entries"
    )
    parser.add_argument("addresses", nargs="+", help="32-bit hex function addresses")
    args = parser.parse_args(argv)
    try:
        paths = decompile(
            args.image,
            args.addresses,
            project_dir=args.project_dir,
            outdir=args.outdir,
            listings=args.listings,
            force=args.force,
        )
    except (DecompileError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return error.code if isinstance(error, DecompileError) else 1
    else:
        for path in paths:
            print(path)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

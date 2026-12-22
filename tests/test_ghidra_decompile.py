"""Cached headless decompilation acceptance and rollback without a live Ghidra run."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from tools.ghidra import decompile

if TYPE_CHECKING:
    from collections.abc import Callable


def _fixture_repo(tmp_path: Path) -> tuple[Path, str]:
    image_bytes = b"\x00" * 256
    image_sha = hashlib.sha256(image_bytes).hexdigest()
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "app.bin").write_bytes(image_bytes)
    (tmp_path / "defs").mkdir()
    (tmp_path / "defs" / "firmware-images.toml").write_text(
        "\n".join(
            (
                "schema_version = 1",
                "",
                "[[image]]",
                'id = "fixture-app"',
                'family = "FIX"',
                'component = "APP"',
                'release = "FIX0001"',
                'role = "executable"',
                'local_path = "work/app.bin"',
                f"size_bytes = {len(image_bytes)}",
                f'sha256 = "{image_sha}"',
                'byte_order = "little-endian"',
                "runtime_base = 0x00001000",
                'processor = "SuperH4:LE:32:default"',
                'compiler_spec = "default"',
                'ghidra_project = "fixture-proj"',
                'ghidra_program = "APP.BIN"',
                'ghidra_export = "work/export"',
                'definitions = "defs/fixture-app"',
                "",
            )
        ),
        encoding="utf-8",
    )
    scripts_dir = tmp_path / "tools" / "ghidra"
    scripts_dir.mkdir(parents=True)
    (scripts_dir / "headless-analyze.sh").write_text(
        "#!/usr/bin/env bash\nGHIDRA_VERSION=12.1.4\n", encoding="utf-8"
    )
    for name in decompile.CACHE_SCRIPTS:
        (scripts_dir / name).write_text(f"// {name}\n", encoding="utf-8")
    return tmp_path, image_sha


def _seed_cache(
    target: Path,
    key: str = "accepted",
    text: str = "// FUN_00001000 @ 00001000 size=8\naccepted\n",
) -> None:
    target.mkdir(parents=True, exist_ok=True)
    (target / "decomp_00001000.c").write_text(text, encoding="utf-8")
    (target / ".decompile-key").write_text(key + "\n", encoding="utf-8")
    (target / ".decompile-files.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "key": key,
                "files": {
                    "decomp_00001000.c": hashlib.sha256(
                        text.encode("utf-8")
                    ).hexdigest()
                },
            }
        ),
        encoding="utf-8",
    )


def _disk_state(path: Path) -> dict[str, bytes]:
    return {
        str(item.relative_to(path)): item.read_bytes()
        for item in path.rglob("*")
        if item.is_file()
    }


def _fake_runner(
    image_sha: str,
    *,
    fail: str | None = None,
    on_run: Callable[[], None] | None = None,
) -> Callable[..., SimpleNamespace]:
    def run(command: list[str], **_kwargs: object) -> SimpleNamespace:
        assert "-readOnly" in command
        assert "-noanalysis" in command
        if fail == "process":
            return SimpleNamespace(returncode=1, stdout="", stderr="primary failed")
        sha_index = command.index("ProgramSha256.java") + 1
        sha_path = Path(command[sha_index])
        stage = sha_path.parent
        sha_path.write_text(
            ("0" * 64 if fail == "image" else image_sha) + "\n", encoding="utf-8"
        )
        if "DecompileFunctions.java" in command:
            index = command.index("DecompileFunctions.java") + 2
            while index < len(command) and command[index] != "-postScript":
                entry = command[index]
                text = f"// FUN_{entry} @ {entry} size=8\nvoid FUN_{entry}(void) {{}}\n"
                if fail == "decompiler":
                    text += "// decompile failed: rejected\n"
                if fail != "missing":
                    (stage / f"decomp_{entry}.c").write_text(text, encoding="utf-8")
                index += 1
        if "DumpFunctions.java" in command:
            index = command.index("DumpFunctions.java") + 2
            while index < len(command) and command[index] != "-postScript":
                entry = command[index]
                (stage / f"function_{entry}.txt").write_text(
                    f"// FUN_{entry} @ {entry} size=8\n   {entry}  nop\n",
                    encoding="utf-8",
                )
                index += 1
        if on_run is not None:
            on_run()
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    return run


@pytest.mark.parametrize("failure", ["process", "image", "missing", "decompiler"])
def test_failed_primary_run_keeps_previous_cache_and_key(
    tmp_path: Path, failure: str
) -> None:
    root, sha = _fixture_repo(tmp_path)
    target = tmp_path / "cache"
    _seed_cache(target)
    accepted = _disk_state(target)
    with (
        patch.object(
            decompile.subprocess, "run", side_effect=_fake_runner(sha, fail=failure)
        ),
        pytest.raises(decompile.DecompileError),
    ):
        decompile.decompile("fixture-app", ["0x1000"], outdir=target, root=root)
    assert _disk_state(target) == accepted


def test_verified_outputs_promote_and_hit_cache_on_repeat(tmp_path: Path) -> None:
    root, sha = _fixture_repo(tmp_path)
    target = tmp_path / "cache"
    _seed_cache(target)
    with patch.object(
        decompile.subprocess, "run", side_effect=_fake_runner(sha)
    ) as run:
        paths = decompile.decompile(
            "fixture-app", ["0x00001000"], outdir=target, listings=True, root=root
        )
        assert [path.name for path in paths] == [
            "decomp_00001000.c",
            "function_00001000.txt",
        ]
        assert "void FUN_00001000" in paths[0].read_text(encoding="utf-8")
        again = decompile.decompile(
            "fixture-app", ["1000"], outdir=target, listings=True, root=root
        )
        assert again == paths
        assert run.call_count == 1


def test_modified_cached_output_is_rebuilt_not_served(tmp_path: Path) -> None:
    root, sha = _fixture_repo(tmp_path)
    target = tmp_path / "cache"
    key = decompile.cache_key("fixture-app", "fixture-proj", "APP.BIN", sha, root=root)
    _seed_cache(target, key=key)
    (target / "decomp_00001000.c").write_text(
        "// FUN_00001000 @ 00001000 size=8\ntampered\n", encoding="utf-8"
    )
    with patch.object(
        decompile.subprocess, "run", side_effect=_fake_runner(sha)
    ) as run:
        paths = decompile.decompile("fixture-app", ["1000"], outdir=target, root=root)
        assert run.call_count == 1
        assert "tampered" not in paths[0].read_text(encoding="utf-8")


def test_changed_script_during_run_refuses_inflight_outputs(tmp_path: Path) -> None:
    root, sha = _fixture_repo(tmp_path)
    target = tmp_path / "cache"
    _seed_cache(target)
    accepted = _disk_state(target)
    script = root / "tools" / "ghidra" / "DecompileFunctions.java"

    def mutate() -> None:
        script.write_text("// modified in flight\n", encoding="utf-8")

    with (
        patch.object(
            decompile.subprocess, "run", side_effect=_fake_runner(sha, on_run=mutate)
        ),
        pytest.raises(decompile.DecompileError, match="cache key changed"),
    ):
        decompile.decompile("fixture-app", ["1000"], outdir=target, root=root)
    assert _disk_state(target) == accepted


def test_out_of_range_and_symlink_cache_refuse_before_running_ghidra(
    tmp_path: Path,
) -> None:
    root, _sha = _fixture_repo(tmp_path)
    actual, link = tmp_path / "actual", tmp_path / "link"
    _seed_cache(actual)
    link.symlink_to(actual, target_is_directory=True)
    with patch.object(decompile.subprocess, "run") as run:
        with pytest.raises(decompile.DecompileError, match="outside"):
            decompile.decompile("fixture-app", ["0x2000"], outdir=actual, root=root)
        with pytest.raises(decompile.DecompileError, match="nonsymlink"):
            decompile.decompile("fixture-app", ["0x1000"], outdir=link, root=root)
    assert not run.called

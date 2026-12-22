"""Tests for CI release notes generator and synthetic Ghidra project support."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
from typing import TYPE_CHECKING
from unittest import mock

import pytest

from tools import build_firmware
from tools.ci import release_notes

if TYPE_CHECKING:
    from collections.abc import Sequence


def _git(repo: Path, *args: str) -> str:
    git = shutil.which("git")
    assert git is not None
    return subprocess.check_output(  # noqa: S603
        [git, *args], cwd=repo, encoding="utf-8"
    ).strip()


def _init_repo(repo: Path) -> None:
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")


def _commit(repo: Path, filename: str, content: str, message: str) -> str:
    (repo / filename).write_text(content, encoding="utf-8")
    _git(repo, "add", filename)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def test_write_release_notes_groups_conventional_commits_and_checksums(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)

    c1 = _commit(repo, "a.txt", "1", "feat: initial release")
    _git(repo, "tag", "build-20261220-010000-" + c1[:8], c1)
    c2 = _commit(repo, "b.txt", "2", "feat(carplay): add CP08 bulk streamer")
    c3 = _commit(repo, "c.txt", "3", "fix(mfd): guard negative coolant offset")
    c4 = _commit(repo, "d.txt", "4", "refactor(ci): simplify build runner")
    c5 = _commit(repo, "e.txt", "5", "docs(readme): refresh demo showcase")

    assets = tmp_path / "assets"
    assets.mkdir()
    payload = b"PK\x03\x04fake-sh4-blobs-zip"
    (assets / "sh4-blobs.zip").write_bytes(payload)
    expected_sha = hashlib.sha256(payload).hexdigest()

    out_md = tmp_path / "release-notes.md"
    release_notes.write_release_notes(assets, out_md, revision=c5, root=repo)

    text = out_md.read_text(encoding="utf-8")
    assert f"Build from commit `{c5}`." in text
    assert f"Changes since `build-20261220-010000-{c1[:8]}`." in text
    assert "## Features" in text
    assert f"- **carplay** - add CP08 bulk streamer (`{c2[:7]}`)" in text
    assert "## Fixes" in text
    assert f"- **mfd** - guard negative coolant offset (`{c3[:7]}`)" in text
    assert "## Refactoring" in text
    assert f"- **ci** - simplify build runner (`{c4[:7]}`)" in text
    assert "## Docs, CI, and other changes" in text
    assert f"- **readme** - refresh demo showcase (`{c5[:7]}`)" in text
    assert (
        f"| Pre-built SH-4 firmware blobs (X2J92044) | `sh4-blobs.zip` | `{expected_sha}` |"
        in text
    )

    sums = (assets / "SHA256SUMS.txt").read_text(encoding="ascii")
    assert sums == f"{expected_sha}  sh4-blobs.zip\n"


def test_write_release_notes_missing_asset_raises(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    head = _commit(repo, "a.txt", "1", "chore: seed")

    assets = tmp_path / "assets"
    assets.mkdir()
    with pytest.raises(FileNotFoundError, match=r"sh4-blobs\.zip"):
        release_notes.write_release_notes(
            assets, tmp_path / "notes.md", revision=head, root=repo
        )


def test_ensure_ghidra_project_synthetic_uses_isolated_project_name(
    tmp_path: Path,
) -> None:
    recorded_cmds: list[list[str]] = []
    seen_seed_bytes: list[bytes] = []

    def fake_run(
        cmd: Sequence[str], **_kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(list(cmd))
        proj_dir = Path(cmd[1])
        proj_name = cmd[2]
        seed_path = Path(cmd[cmd.index("-import") + 1])
        assert seed_path.name == build_firmware.GHIDRA_SYNTHETIC_PROGRAM_NAME
        seen_seed_bytes.append(seed_path.read_bytes())
        (proj_dir / f"{proj_name}.gpr").write_text("mock-gpr", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    with mock.patch.object(build_firmware.subprocess, "run", side_effect=fake_run):
        gpr, proj_name, prog_name = build_firmware.ensure_ghidra_project(
            synthetic_project=True,
            root=tmp_path,
        )

    assert proj_name == build_firmware.GHIDRA_SYNTHETIC_PROJECT_NAME
    assert prog_name == build_firmware.GHIDRA_SYNTHETIC_PROGRAM_NAME
    assert proj_name != build_firmware.GHIDRA_PROJECT_NAME
    assert gpr.is_file()
    assert len(recorded_cmds) == 1
    cmd = recorded_cmds[0]
    assert "-processor" in cmd
    assert "SuperH4:LE:32:default" in cmd
    assert seen_seed_bytes == [b"\x00" * 16]
    assert not (tmp_path / build_firmware.GHIDRA_PROJECT_DIR / prog_name).exists()

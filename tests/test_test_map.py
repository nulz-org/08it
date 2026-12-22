"""The test map of `make test-changed` covers every test path and narrows edits."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import tomllib
from typing import TYPE_CHECKING

import pytest

from tools import changed_tests

if TYPE_CHECKING:
    from collections.abc import Callable

ROOT = Path(__file__).resolve().parents[1]
SUBSYSTEMS = changed_tests.load_map()


def _tracked(*patterns: str) -> list[str]:
    git = shutil.which("git")
    assert git is not None
    return subprocess.run(  # noqa: S603
        [git, "ls-files", "--cached", "--others", "--exclude-standard", *patterns],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()


def _testpaths() -> set[str]:
    with (ROOT / "pyproject.toml").open("rb") as source:
        return set(tomllib.load(source)["tool"]["pytest"]["ini_options"]["testpaths"])


def test_every_test_directory_is_reachable() -> None:
    assert {
        directory for subsystem in SUBSYSTEMS for directory in subsystem.pytest
    } == _testpaths()
    for directory in _testpaths():
        files = [path for path in _tracked(f"{directory}/*") if path.endswith(".py")]
        assert files, directory
        selection = changed_tests.select(files, SUBSYSTEMS)
        assert not selection.unmapped, directory
        assert directory in selection.pytest


def test_every_mapped_module_selects_the_tests_that_import_it() -> None:
    py_files = changed_tests.python_files(ROOT)
    graph, parse_errors = changed_tests.build_import_graph(py_files, root=ROOT)
    assert not parse_errors
    missing = []
    for test in sorted(path for path in py_files if changed_tests._is_test_file(path)):
        directory = changed_tests._test_directory(test)
        for module in sorted(changed_tests.closure({test}, graph) - {test}):
            selection = changed_tests.select([module], SUBSYSTEMS)
            if not selection.unmapped and directory not in selection.pytest:
                missing.append(f"{module} -> {directory} (via {test})")
    assert not missing, "\n".join(missing)


def _path(*parts: str) -> str:
    return "/".join(parts)


def test_file_level_narrowing_selects_only_importing_test_files() -> None:
    sample_tool = _path("tools", "hdd1_manifest.py")
    sample_test = _path("tests", "test_hdd1_manifest.py")
    targets = changed_tests.narrow_pytest_targets(
        (sample_tool,), changed_tests.select((sample_tool,), SUBSYSTEMS), SUBSYSTEMS
    )
    assert targets == (sample_test,)

    data = ("defs/firmware-images.toml",)
    data_targets = changed_tests.narrow_pytest_targets(
        data, changed_tests.select(data, SUBSYSTEMS), SUBSYSTEMS
    )
    assert data_targets == ("tests",)


def test_patterns_keep_single_star_within_a_segment() -> None:
    assert changed_tests.glob_pattern("tools/*.py").fullmatch("tools/app_image.py")
    assert not changed_tests.glob_pattern("tools/*.py").fullmatch(
        "tools/memgraph/model.py"
    )
    assert changed_tests.glob_pattern("defs/**").fullmatch("defs/firmware-images.toml")


def test_malformed_map_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "map.toml"
    path.write_text('[[subsystem]]\nname = "a"\npaths = ["a/*.py"]\n', encoding="utf-8")
    with pytest.raises(changed_tests.MapError, match="selects no tests"):
        changed_tests.load_map(path)
    path.write_text(
        '[[subsystem]]\nname = "a"\npaths = ["a/*"]\npytest = ["tests"]\n'
        '[[subsystem]]\nname = "a"\npaths = ["b/*"]\npytest = ["tests"]\n',
        encoding="utf-8",
    )
    with pytest.raises(changed_tests.MapError, match="missing or repeated"):
        changed_tests.load_map(path)


class _Calls:
    def __init__(self, capsys: pytest.CaptureFixture[str]) -> None:
        self.capsys = capsys
        self.runs: list[tuple[list[str], str]] = []

    def __call__(self, command: list[str], cwd: Path) -> int:
        self.runs.append((command, self.capsys.readouterr().out))
        return 0


def test_unmapped_path_is_named_and_falls_back_to_make_test(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sample = _path("tools", "hdd1_manifest.py")
    monkeypatch.setattr(changed_tests, "resolve_base", lambda base: "HEAD")
    monkeypatch.setattr(
        changed_tests, "changed_paths", lambda base: ("pyproject.toml", sample)
    )
    calls = _Calls(capsys)
    monkeypatch.setattr(changed_tests.subprocess, "call", calls)
    assert changed_tests.main([]) == 0
    ((command, printed),) = calls.runs
    assert command == ["make", "test"]
    assert "test-changed: unmapped path pyproject.toml\n" in printed
    assert f"unmapped path {sample}" not in printed
    assert printed.endswith("test-changed: running make test\n")


def test_selected_targets_are_printed_before_they_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sample_tool = _path("tools", "hdd1_manifest.py")
    sample_test = _path("tests", "test_hdd1_manifest.py")
    monkeypatch.setattr(changed_tests, "resolve_base", lambda base: "HEAD")
    monkeypatch.setattr(changed_tests, "changed_paths", lambda base: (sample_tool,))
    calls = _Calls(capsys)
    monkeypatch.setattr(changed_tests.subprocess, "call", calls)
    assert changed_tests.main(["--pytest", "uv run pytest"]) == 0
    ((pytest_command, printed),) = calls.runs
    assert pytest_command == [
        "uv",
        "run",
        "pytest",
        "-q",
        "-m",
        "not slow and not graph",
        sample_test,
    ]
    assert f"test-changed: pytest {sample_test}\n" in printed


def test_directory_selection_uses_xdist_and_single_file_skips_xdist() -> None:
    sample_test = _path("tests", "test_hdd1_manifest.py")
    assert "-n" not in changed_tests._pytest_command("uv run pytest", (sample_test,))
    directory_cmd = changed_tests._pytest_command("uv run pytest", ("tests",))
    assert directory_cmd[:7] == ["uv", "run", "pytest", "-q", "-n", "auto", "--dist"]


def _repository(path: Path) -> Callable[..., None]:
    git_bin = shutil.which("git")
    assert git_bin is not None

    def git(*arguments: str) -> None:
        subprocess.run(  # noqa: S603
            [
                git_bin,
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *arguments,
            ],
            cwd=path,
            check=True,
            capture_output=True,
        )

    git("init", "-q")
    (path / ".gitignore").write_text("*.log\n", encoding="utf-8")
    (path / "base.txt").write_text("base\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-q", "-m", "base")
    return git


def test_auto_base_uses_origin_master_when_present_and_head_otherwise(
    tmp_path: Path,
) -> None:
    git = _repository(tmp_path)
    assert changed_tests.resolve_base("auto", root=tmp_path) == "HEAD"
    git("update-ref", "refs/remotes/origin/master", "HEAD")
    assert changed_tests.resolve_base("auto", root=tmp_path) == "origin/master"


def test_changed_paths_join_commits_index_worktree_and_untracked(
    tmp_path: Path,
) -> None:
    git = _repository(tmp_path)
    git("update-ref", "refs/remotes/origin/master", "HEAD")
    (tmp_path / "committed.txt").write_text("c\n", encoding="utf-8")
    git("add", "committed.txt")
    git("commit", "-q", "-m", "next")
    (tmp_path / "base.txt").write_text("edited\n", encoding="utf-8")
    (tmp_path / "staged.txt").write_text("s\n", encoding="utf-8")
    git("add", "staged.txt")
    (tmp_path / "untracked.txt").write_text("u\n", encoding="utf-8")
    (tmp_path / "ignored.log").write_text("i\n", encoding="utf-8")
    assert changed_tests.changed_paths(root=tmp_path) == (
        "base.txt",
        "committed.txt",
        "staged.txt",
        "untracked.txt",
    )


def test_missing_explicit_base_is_refused(tmp_path: Path) -> None:
    _repository(tmp_path)
    with pytest.raises(changed_tests.MapError, match="rev-parse"):
        changed_tests.changed_paths(base="refs/remotes/origin/absent", root=tmp_path)

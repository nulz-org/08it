"""Tests for the parallel `make check` lane orchestrator and file limits."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
from typing import TYPE_CHECKING

from tools import run_checks

if TYPE_CHECKING:
    import pytest


def test_build_lanes_default_runs_offline_only() -> None:
    offline, preflight = run_checks.build_lanes("uv run python")
    labels = [label for label, _ in offline]
    assert labels == [
        "compileall",
        "single-source",
        "ruff-check",
        "ruff-format",
        "ty",
        "deptry",
        "vulture",
        "actionlint",
        "tombi",
    ]
    assert preflight == []


def test_build_lanes_with_graph_preflight_covers_all_locked_programs() -> None:
    offline, preflight = run_checks.build_lanes(
        "uv run python", with_graph_preflight=True
    )
    assert len(offline) == 9
    expected_programs = run_checks.locked_program_ids()
    assert expected_programs
    assert [label for label, _ in preflight] == [
        f"graph-preflight:{program_id}" for program_id in expected_programs
    ]
    for _, argv in preflight:
        assert argv[-1] == "--dry-run"


def test_syntax_validators_pass_on_repository() -> None:
    label_json, _, rc_json, out_json, err_json = run_checks.validate_json_files()
    assert label_json == "json-syntax"
    assert rc_json == 0, err_json
    assert "status=PASS" in out_json

    label_toml, _, rc_toml, out_toml, err_toml = run_checks.validate_toml_files()
    assert label_toml == "toml-syntax"
    assert rc_toml == 0, err_toml
    assert "status=PASS" in out_toml


def _write_pyproject(root: Path, *, max_lines: int, test_max_lines: int) -> None:
    (root / "pyproject.toml").write_text(
        f"[tool.file_limits]\nmax_lines = {max_lines}\ntest_max_lines = {test_max_lines}\n",
        encoding="utf-8",
    )


def test_file_limits_git_discovery_respects_gitignore(tmp_path: Path) -> None:
    git = shutil.which("git")
    assert git is not None
    subprocess.run([git, "init", "-q"], cwd=tmp_path, check=True)  # noqa: S603
    _write_pyproject(tmp_path, max_lines=5, test_max_lines=8)
    (tmp_path / ".gitignore").write_text("ignored_dir/\n", encoding="utf-8")

    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "ok.py").write_text("x = 1\n" * 5, encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_ok.py").write_text("x = 1\n" * 8, encoding="utf-8")
    (tmp_path / "ignored_dir").mkdir()
    (tmp_path / "ignored_dir" / "huge.py").write_text("x = 1\n" * 50, encoding="utf-8")

    label, _, rc, out, err = run_checks.validate_file_limits(tmp_path)
    assert label == "file-limits"
    assert rc == 0, err
    assert "status=PASS" in out

    (tmp_path / "tools" / "too_long.py").write_text("x = 1\n" * 6, encoding="utf-8")
    (tmp_path / "tests" / "test_too_long.py").write_text(
        "x = 1\n" * 9, encoding="utf-8"
    )
    _, _, rc_fail, _, err_fail = run_checks.validate_file_limits(tmp_path)
    assert rc_fail == 1
    assert "tools/too_long.py: 6 lines exceeds limit of 5" in err_fail
    assert "tests/test_too_long.py: 9 lines exceeds limit of 8" in err_fail
    assert "ignored_dir/huge.py" not in err_fail


def test_file_limits_walk_fallback_without_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_pyproject(tmp_path, max_lines=4, test_max_lines=7)
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "ok.py").write_text("x = 1\n" * 4, encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_ok.py").write_text("x = 1\n" * 7, encoding="utf-8")
    # Generated/build/venv directories must be skipped in walk fallback.
    for excluded in (".venv", "work", "artifacts", "build", "dist", "__pycache__"):
        (tmp_path / excluded).mkdir()
        (tmp_path / excluded / "huge.py").write_text("x = 1\n" * 99, encoding="utf-8")

    # Non-git directory uses walk fallback without calling git.
    label, _, rc, out, err = run_checks.validate_file_limits(tmp_path)
    assert label == "file-limits"
    assert rc == 0, err
    assert "python_files=2" in out

    # Even with a .git entry present, unavailable git falls back to walk.
    (tmp_path / ".git").mkdir()

    def _no_git() -> str:
        raise OSError("git unavailable")

    monkeypatch.setattr(run_checks, "_git_executable", _no_git)

    (tmp_path / "tools" / "over.py").write_text("x = 1\n" * 5, encoding="utf-8")
    _, _, rc_fail, _, err_fail = run_checks.validate_file_limits(tmp_path)
    assert rc_fail == 1
    assert "tools/over.py: 5 lines exceeds limit of 4" in err_fail


def test_shellcheck_validator_and_file_limits_cli_pass_on_repository(
    tmp_path: Path,
) -> None:
    label, _, rc, out, err = run_checks.validate_shell_scripts(sys.executable)
    assert label == "shellcheck"
    assert rc == 0, err
    assert "status=PASS" in out
    assert run_checks.main(["--file-limits"]) == 0

    git = shutil.which("git")
    assert git is not None
    subprocess.run([git, "init", "-q"], cwd=tmp_path, check=True)  # noqa: S603
    _, _, rc_empty, out_empty, err_empty = run_checks.validate_shell_scripts(
        sys.executable, root=tmp_path
    )
    assert rc_empty == 0, err_empty
    assert "shell_scripts=0" in out_empty

    (tmp_path / "bad.sh").write_text("#!/bin/sh\necho $unquoted\n", encoding="utf-8")
    _, _, rc_bad, out_bad, err_bad = run_checks.validate_shell_scripts(
        sys.executable, root=tmp_path
    )
    assert rc_bad != 0
    assert "SC2086" in (out_bad + err_bad)


def test_tool_command_and_missing_executable_handling() -> None:
    assert run_checks._tool_command("uv run python", "ruff", "check") == [
        "uv",
        "run",
        "ruff",
        "check",
    ]
    assert run_checks._tool_command(
        "/opt/homebrew/bin/uv run --offline python3.11", "ty", "check"
    ) == ["/opt/homebrew/bin/uv", "run", "--offline", "ty", "check"]
    assert run_checks._tool_command(sys.executable, "shellcheck") == [
        str(Path(sys.executable).parent / "shellcheck")
    ]
    label, _, rc, _, err = run_checks._run_command(
        "missing-tool", ["definitely-nonexistent-08it-tool-binary"]
    )
    assert label == "missing-tool"
    assert rc == 1
    assert err

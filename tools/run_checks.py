"""Run independent `make check` lanes in parallel."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
PROJECTION_LOCKS = ROOT / "defs" / "projection-locks.toml"
EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "artifacts",
        "build",
        "dist",
        "node_modules",
        "tmp",
        "work",
    }
)


def _run_command(
    label: str, argv: list[str], *, cwd: Path = ROOT
) -> tuple[str, list[str], int, str, str]:
    try:
        result = subprocess.run(  # noqa: S603
            argv,
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        return label, argv, 1, "", f"{error}\n"
    return label, argv, result.returncode, result.stdout, result.stderr


def _run_sequence(
    steps: list[tuple[str, list[str]]],
) -> list[tuple[str, list[str], int, str, str]]:
    results: list[tuple[str, list[str], int, str, str]] = []
    for label, argv in steps:
        outcome = _run_command(label, argv)
        results.append(outcome)
        if outcome[2] != 0:
            break
    return results


def _git_executable() -> str:
    git = shutil.which("git")
    if git is None:
        raise OSError("git executable not found in PATH")
    return git


def _tracked_files(*patterns: str, root: Path = ROOT) -> list[Path]:
    result = subprocess.run(  # noqa: S603
        [
            _git_executable(),
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            *patterns,
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    paths: list[Path] = []
    for rel in sorted(set(filter(None, result.stdout.split("\0")))):
        candidate = root / rel
        if candidate.is_file():
            paths.append(candidate)
    return paths


def _is_excluded(rel: Path) -> bool:
    return any(part in EXCLUDED_DIRS for part in rel.parts)


def _discover_python_files_via_git(root: Path) -> list[Path] | None:
    if not (root / ".git").exists():
        return None
    try:
        result = subprocess.run(  # noqa: S603
            [
                _git_executable(),
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
                "--",
                "*.py",
            ],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if result.returncode != 0:
        return None
    discovered: list[Path] = []
    for rel_str in sorted(set(filter(None, result.stdout.split("\0")))):
        rel = Path(rel_str)
        if _is_excluded(rel):
            continue
        candidate = root / rel
        if candidate.is_file():
            discovered.append(candidate)
    return discovered


def discover_python_files(root: Path = ROOT) -> list[Path]:
    """Discover repository `.py` files via git, falling back to directory walk."""
    via_git = _discover_python_files_via_git(root)
    if via_git is not None:
        return via_git

    walked: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in EXCLUDED_DIRS)
        base = Path(dirpath)
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            candidate = base / filename
            if candidate.is_file():
                walked.append(candidate)
    return sorted(walked)


def load_file_limits(root: Path = ROOT) -> tuple[int, int]:
    pyproject = root / "pyproject.toml"
    with pyproject.open("rb") as stream:
        document = tomllib.load(stream)
    section = document.get("tool", {}).get("file_limits")
    if not isinstance(section, dict):
        raise ValueError(f"{pyproject}: missing [tool.file_limits] configuration")
    max_lines = section.get("max_lines")
    test_max_lines = section.get("test_max_lines")
    if not isinstance(max_lines, int) or isinstance(max_lines, bool) or max_lines <= 0:
        raise ValueError(f"{pyproject}: [tool.file_limits].max_lines must be > 0")
    if (
        not isinstance(test_max_lines, int)
        or isinstance(test_max_lines, bool)
        or test_max_lines <= 0
    ):
        raise ValueError(f"{pyproject}: [tool.file_limits].test_max_lines must be > 0")
    return max_lines, test_max_lines


def _is_test_path(rel: Path) -> bool:
    return bool(rel.parts) and (rel.parts[0] == "tests" or "tests" in rel.parts[:-1])


def validate_file_limits(root: Path = ROOT) -> tuple[str, list[str], int, str, str]:
    try:
        max_lines, test_max_lines = load_file_limits(root)
    except (OSError, tomllib.TOMLDecodeError, ValueError) as error:
        return "file-limits", ["validate-file-limits"], 1, "", f"{error}\n"

    files = discover_python_files(root)
    violations: list[str] = []
    for path in files:
        rel = path.relative_to(root)
        limit = test_max_lines if _is_test_path(rel) else max_lines
        try:
            with path.open("rb") as stream:
                line_count = sum(1 for _ in stream)
        except OSError as error:
            violations.append(f"{rel.as_posix()}: cannot read file: {error}")
            continue
        if line_count > limit:
            violations.append(
                f"{rel.as_posix()}: {line_count} lines exceeds limit of {limit}"
            )
    if violations:
        return (
            "file-limits",
            ["validate-file-limits"],
            1,
            "",
            "\n".join(violations) + "\n",
        )
    return (
        "file-limits",
        ["validate-file-limits"],
        0,
        f"status=PASS python_files={len(files)} max_lines={max_lines} test_max_lines={test_max_lines}\n",
        "",
    )


def validate_json_files(root: Path = ROOT) -> tuple[str, list[str], int, str, str]:
    try:
        files = [
            path
            for path in _tracked_files("refs", "configs", "defs", root=root)
            if path.suffix == ".json"
        ]
    except (OSError, subprocess.CalledProcessError) as error:
        return "json-syntax", ["validate-json"], 1, "", f"{error}\n"
    errors: list[str] = []
    for path in files:
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            errors.append(f"{path.relative_to(root)}: {error}")
    if errors:
        return "json-syntax", ["validate-json"], 1, "", "\n".join(errors) + "\n"
    return (
        "json-syntax",
        ["validate-json"],
        0,
        f"status=PASS json_files={len(files)}\n",
        "",
    )


def validate_toml_files(root: Path = ROOT) -> tuple[str, list[str], int, str, str]:
    try:
        files = [
            path
            for path in _tracked_files(
                "pyproject.toml", "tombi.toml", "configs", "defs", "tools", root=root
            )
            if path.suffix == ".toml"
        ]
    except (OSError, subprocess.CalledProcessError) as error:
        return "toml-syntax", ["validate-toml"], 1, "", f"{error}\n"
    errors: list[str] = []
    for path in files:
        try:
            with path.open("rb") as stream:
                tomllib.load(stream)
        except (OSError, tomllib.TOMLDecodeError) as error:
            errors.append(f"{path.relative_to(root)}: {error}")
    if errors:
        return "toml-syntax", ["validate-toml"], 1, "", "\n".join(errors) + "\n"
    return (
        "toml-syntax",
        ["validate-toml"],
        0,
        f"status=PASS toml_files={len(files)}\n",
        "",
    )


def _tool_command(python_cmd: str, tool: str, *args: str) -> list[str]:
    py = shlex.split(python_cmd)
    if (
        len(py) >= 3
        and Path(py[0]).name == "uv"
        and py[1] == "run"
        and Path(py[-1]).name.startswith("python")
    ):
        return [*py[:-1], tool, *args]
    if py:
        sibling = Path(py[0]).parent / tool
        if sibling.is_file():
            return [str(sibling), *args]
    return [tool, *args]


def validate_shell_scripts(
    python_cmd: str, root: Path = ROOT
) -> tuple[str, list[str], int, str, str]:
    try:
        scripts = _tracked_files("*.sh", root=root)
    except (OSError, subprocess.CalledProcessError) as error:
        return (
            "shellcheck",
            _tool_command(python_cmd, "shellcheck"),
            1,
            "",
            f"{error}\n",
        )
    argv = _tool_command(
        python_cmd,
        "shellcheck",
        "--",
        *(path.relative_to(root).as_posix() for path in scripts),
    )
    if not scripts:
        return "shellcheck", argv, 0, "status=PASS shell_scripts=0\n", ""
    label, cmd, rc, out, err = _run_command("shellcheck", argv, cwd=root)
    if rc == 0 and not out:
        out = f"status=PASS shell_scripts={len(scripts)}\n"
    return label, cmd, rc, out, err


def locked_program_ids(lock_path: Path = PROJECTION_LOCKS) -> list[str]:
    with lock_path.open("rb") as stream:
        document = tomllib.load(stream)
    return [row["program_id"] for row in document.get("projection", [])]


def build_lanes(
    python_cmd: str, *, with_graph_preflight: bool = False
) -> tuple[list[tuple[str, list[str]]], list[tuple[str, list[str]]]]:
    py = shlex.split(python_cmd)

    offline_checks = [
        ("compileall", [*py, "-m", "compileall", "-q", "tools", "tests"]),
        ("single-source", [*py, "tools/single_source.py", "--check"]),
        ("ruff-check", _tool_command(python_cmd, "ruff", "check", ".")),
        ("ruff-format", _tool_command(python_cmd, "ruff", "format", "--check", ".")),
        ("ty", _tool_command(python_cmd, "ty", "check")),
        ("deptry", _tool_command(python_cmd, "deptry", ".")),
        ("vulture", _tool_command(python_cmd, "vulture")),
        ("actionlint", _tool_command(python_cmd, "actionlint")),
        (
            "tombi",
            _tool_command(
                python_cmd, "tombi", "lint", "--offline", "--error-on-warnings"
            ),
        ),
    ]

    preflight_lane: list[tuple[str, list[str]]] = []
    if with_graph_preflight:
        preflight_lane.extend(
            (
                f"graph-preflight:{program_id}",
                [*py, "tools/memgraph/ingest.py", program_id, "--dry-run"],
            )
            for program_id in locked_program_ids()
        )

    return offline_checks, preflight_lane


def _emit(outcome: tuple[str, list[str], int, str, str]) -> int:
    label, argv, returncode, stdout, stderr = outcome
    print(f"check[{label}]: {' '.join(argv)}", flush=True)
    if stdout:
        sys.stdout.write(stdout)
        if not stdout.endswith("\n"):
            sys.stdout.write("\n")
    if stderr:
        sys.stderr.write(stderr)
        if not stderr.endswith("\n"):
            sys.stderr.write("\n")
    sys.stdout.flush()
    sys.stderr.flush()
    return returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", default="uv run python")
    parser.add_argument(
        "--file-limits",
        action="store_true",
        help="run only the [tool.file_limits] check",
    )
    parser.add_argument(
        "--with-graph-preflight",
        action="store_true",
        help="also run Memgraph dry-run preflight for all locked programs",
    )
    args = parser.parse_args(argv)

    if args.file_limits:
        return 0 if _emit(validate_file_limits()) == 0 else 1

    offline_checks, preflight_lane = build_lanes(
        args.python, with_graph_preflight=args.with_graph_preflight
    )

    with ThreadPoolExecutor(max_workers=8) as pool:
        local_futures = [
            pool.submit(validate_json_files),
            pool.submit(validate_toml_files),
            pool.submit(validate_file_limits),
            pool.submit(validate_shell_scripts, args.python),
        ]
        offline_futures = [
            pool.submit(_run_command, label, cmd) for label, cmd in offline_checks
        ]
        preflight_future = (
            pool.submit(_run_sequence, preflight_lane) if preflight_lane else None
        )

        outcomes = [future.result() for future in local_futures]
        outcomes.extend(future.result() for future in offline_futures)
        if preflight_future is not None:
            outcomes.extend(preflight_future.result())

    failed = 0
    for outcome in outcomes:
        if _emit(outcome) != 0:
            failed += 1
    if failed:
        print(f"make check: {failed} check(s) failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

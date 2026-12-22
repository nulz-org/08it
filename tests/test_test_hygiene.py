"""Static guardrails that keep the pytest suite fast, scoped, and non-redundant."""

from __future__ import annotations

import ast
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"
SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}


def _test_directories() -> list[Path]:
    with PYPROJECT.open("rb") as handle:
        data = tomllib.load(handle)
    return [ROOT / rel for rel in data["tool"]["pytest"]["ini_options"]["testpaths"]]


def _iter_test_files() -> list[Path]:
    files: list[Path] = []
    for directory in _test_directories():
        if directory.is_dir():
            files.extend(sorted(directory.glob("test_*.py")))
    return files


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        if parent is not None:
            return f"{parent}.{node.attr}"
    return None


def _string_list(node: ast.AST) -> list[str] | None:
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    values: list[str] = []
    for element in node.elts:
        if isinstance(element, ast.Constant) and isinstance(element.value, str):
            values.append(element.value)
        else:
            return None
    return values


def test_pyproject_enforces_fast_test_limits() -> None:
    with PYPROJECT.open("rb") as handle:
        opts = tomllib.load(handle)["tool"]["pytest"]["ini_options"]
    addopts = opts.get("addopts", [])
    assert "tools.pytest_timeout_guard" in addopts
    timeout = float(opts.get("fast_test_timeout", 0))
    budget = float(opts.get("fast_test_budget", 0))
    assert 0 < timeout <= 180, (
        f"fast_test_timeout should stay bounded (<=180s), got {timeout}"
    )
    assert 0 < budget <= timeout, (
        f"fast_test_budget ({budget}) must be positive and <= timeout ({timeout})"
    )


def test_tests_do_not_duplicate_make_check_via_subprocess() -> None:
    violations: list[str] = []
    for path in _iter_test_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            callee = _dotted_name(node.func)
            if callee not in {f"subprocess.{fn}" for fn in SUBPROCESS_FUNCS}:
                continue
            if not node.args:
                continue
            argv = _string_list(node.args[0])
            if argv is None or not argv:
                continue
            duplicates_gate = argv[:2] == ["make", "check"] or any(
                arg.endswith("run_checks.py") for arg in argv
            )
            if duplicates_gate:
                rel = path.relative_to(ROOT)
                violations.append(
                    f"{rel}:{node.lineno}: subprocess invocation {argv!r} duplicates `make check`"
                )
    assert not violations, "\n".join(violations)

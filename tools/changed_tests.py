"""Run the fast tests of the subsystems that the changed paths touch.

The changed paths are those that differ from the base commit in HEAD, the index,
the worktree, and untracked files that `.gitignore` does not exclude.
`tools/test-map.toml` maps them to test directories, and static import analysis
narrows mapped Python edits to the affected `test_*.py` files within those
directories. A path that no subsystem matches selects the complete fast tier,
`make test`. The selection is printed before it runs.
"""

from __future__ import annotations

import argparse
import ast
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "tools" / "test-map.toml"
DEFAULT_BASE = "auto"
REMOTE_BASE = "origin/master"
FALLBACK_BASE = "HEAD"
RUNTIME_DATA_SUBSYSTEM = "runtime data and owners"


class MapError(Exception):
    """The test map or git base is malformed."""


@dataclass(frozen=True)
class Subsystem:
    name: str
    paths: tuple[str, ...]
    pytest: tuple[str, ...]

    def matches(self, path: str) -> bool:
        return any(glob_pattern(pattern).fullmatch(path) for pattern in self.paths)


@dataclass(frozen=True)
class Selection:
    pytest: tuple[str, ...]
    unmapped: tuple[str, ...]


def glob_pattern(pattern: str) -> re.Pattern[str]:
    """Compile a path glob: `*` and `?` stay within a segment, `**` spans segments."""
    parts: list[str] = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("**/", index):
            parts.append("(?:.*/)?")
            index += 3
        elif pattern.startswith("**", index):
            parts.append(".*")
            index += 2
        elif pattern[index] == "*":
            parts.append("[^/]*")
            index += 1
        elif pattern[index] == "?":
            parts.append("[^/]")
            index += 1
        else:
            parts.append(re.escape(pattern[index]))
            index += 1
    return re.compile("".join(parts))


def load_map(path: Path = MAP) -> tuple[Subsystem, ...]:
    with path.open("rb") as source:
        entries = tomllib.load(source).get("subsystem", [])
    subsystems: list[Subsystem] = []
    names: set[str] = set()
    for entry in entries:
        name = entry.get("name")
        if not isinstance(name, str) or not name or name in names:
            raise MapError(f"{path}: subsystem name {name!r} is missing or repeated")
        names.add(name)
        paths = entry.get("paths", [])
        pytest_dirs = entry.get("pytest", [])
        if not paths or not all(isinstance(item, str) and item for item in paths):
            raise MapError(f"{path}: subsystem {name!r} needs path patterns")
        if not pytest_dirs or not all(
            isinstance(item, str) and item for item in pytest_dirs
        ):
            raise MapError(f"{path}: subsystem {name!r} selects no tests")
        unknown = set(entry) - {"name", "paths", "pytest"}
        if unknown:
            raise MapError(
                f"{path}: subsystem {name!r} has unknown keys {sorted(unknown)}"
            )
        subsystems.append(Subsystem(name, tuple(paths), tuple(pytest_dirs)))
    if not subsystems:
        raise MapError(f"{path}: no subsystem is declared")
    return tuple(subsystems)


def _test_directory(path: str) -> str:
    if path.startswith("tests/"):
        return "tests"
    return path.split("/tests/", maxsplit=1)[0] + "/tests"


def _is_test_file(path: str) -> bool:
    if not (path.startswith("tests/") or "/tests/" in path) or not path.endswith(".py"):
        return False
    name = Path(path).name
    return name.startswith("test_") or name.endswith("_test.py")


def python_files(root: Path = ROOT) -> frozenset[str]:
    """Tracked and untracked non-ignored Python files under tools/ and tests/."""
    listed = _git(
        root, "ls-files", "--cached", "--others", "--exclude-standard", "tools", "tests"
    )
    return frozenset(
        path for path in listed if path.endswith(".py") and (root / path).is_file()
    )


def _module_file(dotted: str, known_python: frozenset[str]) -> str | None:
    parts = dotted.split(".")
    base = "/".join(parts)
    for candidate in (f"{base}.py", f"{base}/__init__.py"):
        if candidate in known_python:
            return candidate
    return None


def _resolve_import_target(
    name: str,
    path: str,
    known_python: frozenset[str],
    by_stem: dict[str, list[str]],
) -> str | None:
    target = _module_file(name, known_python)
    if (
        target is None
        and name
        and "." not in name
        and name not in sys.stdlib_module_names
    ):
        beside = (Path(path).parent / f"{name}.py").as_posix()
        if beside in known_python:
            return beside
        if len(by_stem.get(name, ())) == 1:
            (target,) = by_stem[name]
    return target


def _add_target_and_packages(
    target: str, known_python: frozenset[str], found: set[str]
) -> None:
    found.add(target)
    parent = Path(target).parent
    while parent.parts:
        if (init := (parent / "__init__.py").as_posix()) in known_python:
            found.add(init)
        parent = parent.parent


def _file_imports(
    path: str,
    known_python: frozenset[str],
    by_stem: dict[str, list[str]],
    root: Path = ROOT,
) -> set[str]:
    """Repository Python modules that a file imports or names by its repo path."""
    tree = ast.parse((root / path).read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                package = Path(path).parents[node.level - 1]
                module = ".".join([*package.parts, *([module] if module else [])])
            names = [module, *(f"{module}.{alias.name}" for alias in node.names)]
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value in known_python
        ):
            found.add(node.value)
        for name in names:
            target = _resolve_import_target(name, path, known_python, by_stem)
            if target is not None:
                _add_target_and_packages(target, known_python, found)
    found.discard(path)
    return found


def build_import_graph(
    paths: frozenset[str] | set[str], root: Path = ROOT
) -> tuple[dict[str, set[str]], set[str]]:
    """Map each Python file to the repository Python files it directly imports."""
    known = frozenset(paths)
    by_stem: dict[str, list[str]] = defaultdict(list)
    for path in sorted(known):
        by_stem[Path(path).stem].append(path)
    graph: dict[str, set[str]] = {}
    parse_errors: set[str] = set()
    for path in sorted(known):
        try:
            graph[path] = _file_imports(path, known, by_stem, root=root)
        except (OSError, SyntaxError):
            graph[path] = set()
            parse_errors.add(path)
    return graph, parse_errors


def closure(seeds: set[str], graph: dict[str, set[str]]) -> set[str]:
    seen = set(seeds)
    stack = list(seeds)
    while stack:
        for other in graph.get(stack.pop(), ()):
            if other not in seen:
                seen.add(other)
                stack.append(other)
    return seen


def _build_reverse_import_graph(
    py_files: frozenset[str], root: Path
) -> tuple[dict[str, set[str]], set[str]]:
    graph, parse_errors = build_import_graph(py_files, root=root)
    reverse: dict[str, set[str]] = defaultdict(set)
    for importer, imported in graph.items():
        for target in imported:
            reverse[target].add(importer)
    for test_file in py_files:
        if not _is_test_file(test_file):
            continue
        for parent in Path(test_file).parents:
            conftest = str(parent / "conftest.py") if parent.parts else "conftest.py"
            if conftest in py_files:
                reverse[conftest].add(test_file)
    return reverse, parse_errors


def narrow_pytest_targets(
    paths: tuple[str, ...] | list[str],
    selection: Selection,
    subsystems: tuple[Subsystem, ...],
    root: Path = ROOT,
) -> tuple[str, ...]:
    """Narrow subsystem pytest directories to affected test_*.py files for Python edits."""
    if selection.unmapped or not selection.pytest:
        return selection.pytest
    py_files = python_files(root)
    reverse, parse_errors = _build_reverse_import_graph(py_files, root)

    selected_dirs: set[str] = set()
    selected_files: set[str] = set()
    for path in paths:
        matched = [subsystem for subsystem in subsystems if subsystem.matches(path)]
        dirs = {directory for subsystem in matched for directory in subsystem.pytest}
        if not dirs:
            continue
        is_runtime_data = any(
            subsystem.name == RUNTIME_DATA_SUBSYSTEM for subsystem in matched
        )
        if (
            is_runtime_data
            or not path.endswith(".py")
            or path not in py_files
            or path in parse_errors
        ):
            selected_dirs.update(dirs)
            continue
        reached = closure({path}, reverse)
        hit_tests = {
            candidate
            for candidate in reached
            if _is_test_file(candidate) and _test_directory(candidate) in dirs
        }
        if _is_test_file(path) and _test_directory(path) in dirs:
            hit_tests.add(path)
        if hit_tests:
            selected_files.update(hit_tests)
        else:
            selected_dirs.update(dirs)

    narrowed_files = {
        path for path in selected_files if _test_directory(path) not in selected_dirs
    }
    return tuple(sorted(selected_dirs | narrowed_files))


def select(
    paths: tuple[str, ...] | list[str], subsystems: tuple[Subsystem, ...]
) -> Selection:
    pytest_dirs: set[str] = set()
    unmapped: list[str] = []
    for path in paths:
        matched = [subsystem for subsystem in subsystems if subsystem.matches(path)]
        if not matched:
            unmapped.append(path)
        for subsystem in matched:
            pytest_dirs.update(subsystem.pytest)
    return Selection(tuple(sorted(pytest_dirs)), tuple(unmapped))


def _git_executable() -> str:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise MapError("git executable not found")
    return git_bin


def _git(root: Path, *arguments: str) -> list[str]:
    result = subprocess.run(  # noqa: S603
        [_git_executable(), *arguments],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise MapError(f"git {' '.join(arguments)} failed: {result.stderr.strip()}")
    return result.stdout.splitlines()


def resolve_base(base: str = DEFAULT_BASE, root: Path = ROOT) -> str:
    if base != DEFAULT_BASE:
        _git(root, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
        return base
    probe = subprocess.run(  # noqa: S603
        [
            _git_executable(),
            "rev-parse",
            "--verify",
            "--quiet",
            f"{REMOTE_BASE}^{{commit}}",
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode == 0:
        return REMOTE_BASE
    _git(root, "rev-parse", "--verify", "--quiet", f"{FALLBACK_BASE}^{{commit}}")
    return FALLBACK_BASE


def changed_paths(base: str = DEFAULT_BASE, root: Path = ROOT) -> tuple[str, ...]:
    resolved = resolve_base(base, root=root)
    paths: set[str] = set()
    if resolved != "HEAD":
        paths.update(_git(root, "diff", "--name-only", f"{resolved}...HEAD"))
    paths.update(_git(root, "diff", "--name-only", "HEAD"))
    paths.update(_git(root, "ls-files", "--others", "--exclude-standard"))
    return tuple(sorted(path for path in paths if path))


def _pytest_command(pytest_bin: str, targets: tuple[str, ...]) -> list[str]:
    use_xdist = len(targets) > 4 or any(
        not target.endswith(".py") for target in targets
    )
    xdist_args = ("-n", "auto", "--dist", "loadgroup") if use_xdist else ()
    return [
        *shlex.split(pytest_bin),
        "-q",
        *xdist_args,
        "-m",
        "not slow and not graph",
        *targets,
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base",
        default=DEFAULT_BASE,
        help="commit the changes are measured against ('auto' uses origin/master if present, else HEAD)",
    )
    parser.add_argument("--pytest", default="uv run pytest", help="pytest command")
    parser.add_argument(
        "--make", default="make", help="make command for the unmapped fallback"
    )
    parser.add_argument("--dry-run", action="store_true", help="print selection only")
    args = parser.parse_args(argv)
    try:
        resolved_base = resolve_base(args.base)
        paths = changed_paths(resolved_base)
        subsystems = load_map()
        selection = select(paths, subsystems)
        targets = narrow_pytest_targets(paths, selection, subsystems)
    except (OSError, MapError, tomllib.TOMLDecodeError) as error:
        print(f"test-changed: {error}", file=sys.stderr)
        return 2
    print(f"test-changed: {len(paths)} paths differ from {resolved_base}")
    if not paths:
        return 0
    if selection.unmapped:
        for path in selection.unmapped:
            print(f"test-changed: unmapped path {path}")
        print("test-changed: running make test")
        if args.dry_run:
            return 0
        return subprocess.call(  # noqa: S603
            [*shlex.split(args.make), "test"], cwd=ROOT
        )
    for target in targets:
        print(f"test-changed: pytest {target}")
    if args.dry_run or not targets:
        return 0
    return subprocess.call(  # noqa: S603
        _pytest_command(args.pytest, targets), cwd=ROOT
    )


if __name__ == "__main__":
    raise SystemExit(main())

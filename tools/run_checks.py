#!/usr/bin/env python3
"""Run independent `make check` lanes in parallel."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
PROJECTION_LOCKS = ROOT / "defs" / "projection-locks.toml"


def _run_command(label: str, argv: list[str]) -> tuple[str, list[str], int, str, str]:
    result = subprocess.run(
        argv,
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return label, argv, result.returncode, result.stdout, result.stderr


def _run_sequence(
    steps: list[tuple[str, list[str]]],
) -> list[tuple[str, list[str], int, str, str]]:
    results = []
    for label, argv in steps:
        outcome = _run_command(label, argv)
        results.append(outcome)
        if outcome[2] != 0:
            break
    return results


def _tracked_files(*patterns: str) -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", *patterns],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return [
        ROOT / rel
        for rel in sorted(set(filter(None, result.stdout.splitlines())))
        if (ROOT / rel).is_file()
    ]


def validate_json_files() -> tuple[str, list[str], int, str, str]:
    files = [
        path
        for path in _tracked_files("refs", "configs", "defs")
        if path.suffix == ".json"
    ]
    errors: list[str] = []
    for path in files:
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            errors.append(f"{path.relative_to(ROOT)}: {error}")
    if errors:
        return "json-syntax", ["validate-json"], 1, "", "\n".join(errors) + "\n"
    return (
        "json-syntax",
        ["validate-json"],
        0,
        f"status=PASS json_files={len(files)}\n",
        "",
    )


def validate_toml_files() -> tuple[str, list[str], int, str, str]:
    files = [
        path
        for path in _tracked_files("pyproject.toml", "configs", "defs", "tools")
        if path.suffix == ".toml"
    ]
    errors: list[str] = []
    for path in files:
        try:
            with path.open("rb") as stream:
                tomllib.load(stream)
        except (OSError, tomllib.TOMLDecodeError) as error:
            errors.append(f"{path.relative_to(ROOT)}: {error}")
    if errors:
        return "toml-syntax", ["validate-toml"], 1, "", "\n".join(errors) + "\n"
    return (
        "toml-syntax",
        ["validate-toml"],
        0,
        f"status=PASS toml_files={len(files)}\n",
        "",
    )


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
    ]

    preflight_lane: list[tuple[str, list[str]]] = []
    if with_graph_preflight:
        for program_id in locked_program_ids():
            preflight_lane.append(
                (
                    f"graph-preflight:{program_id}",
                    [*py, "tools/memgraph/ingest.py", program_id, "--dry-run"],
                )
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
        "--with-graph-preflight",
        action="store_true",
        help="also run Memgraph dry-run preflight for all locked programs",
    )
    args = parser.parse_args(argv)

    offline_checks, preflight_lane = build_lanes(
        args.python, with_graph_preflight=args.with_graph_preflight
    )

    with ThreadPoolExecutor(max_workers=6) as pool:
        syntax_futures = [
            pool.submit(validate_json_files),
            pool.submit(validate_toml_files),
        ]
        offline_futures = [
            pool.submit(_run_command, label, cmd) for label, cmd in offline_checks
        ]
        preflight_future = (
            pool.submit(_run_sequence, preflight_lane) if preflight_lane else None
        )

        outcomes = [future.result() for future in syntax_futures]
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

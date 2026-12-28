"""Check executable constants and registry bindings against their machine owners."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import re
import sys
import tomllib
from typing import TYPE_CHECKING, Any, TypedDict

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.memgraph.model import (  # noqa: E402
    ENTITY_SOURCE_FIELDS,
    FUNCTION_SOURCE_FIELDS,
    RELATIONSHIP_SOURCE_FIELDS,
    GraphModelError,
    read_registry,
)
from tools.mfd_abi import AbiError, validate_abi  # noqa: E402

if TYPE_CHECKING:
    from tools.memgraph.model import FirmwareImage


class SingleSourceSummary(TypedDict):
    memgraph_version: str
    bolt_port: str
    ghidra_version: str
    locked_programs: list[str]
    mfd_abi: dict[str, int]


COMPOSE = "tools/memgraph/docker-compose.yml"
LIFECYCLE = "tools/memgraph/lifecycle.py"
HEADLESS = "tools/ghidra/headless-analyze.sh"
VERIFY_WORKFLOW = ".github/workflows/verify.yml"
REGISTRY = "defs/firmware-images.toml"
LOCKS = "defs/projection-locks.toml"
MFD_ABI = "defs/mfd-abi.toml"


class SourceError(Exception):
    """An executable copy, pin, or registry binding differs from its machine owner."""


def _text(root: Path, rel: str) -> str:
    try:
        return (root / rel).read_text(encoding="utf-8")
    except OSError as error:
        raise SourceError(f"cannot read {rel}: {error}") from error


def _single(root: Path, rel: str, pattern: str) -> str:
    found = [
        str(match.group(1))
        for match in re.finditer(pattern, _text(root, rel), re.MULTILINE)
    ]
    if len(found) != 1:
        raise SourceError(
            f"{rel} carries {len(found)} values matching {pattern!r}, "
            "exactly one is required"
        )
    return found[0]


def bolt_port(root: Path = ROOT) -> str:
    return _single(root, COMPOSE, r'^\s*-\s*"127\.0\.0\.1:(\d+):7687"')


def ghidra_version(root: Path = ROOT) -> str:
    return _single(root, HEADLESS, r"^GHIDRA_VERSION=([^\s#]+)\s*$")


def check_memgraph_compose_pins(root: Path = ROOT) -> tuple[str, str]:
    mage = _single(root, COMPOSE, r"^\s*image:\s*memgraph/memgraph-mage:([^\s#]+)")
    lab = _single(root, COMPOSE, r"^\s*image:\s*memgraph/lab:([^\s#]+)")
    for name, tag in (("memgraph-mage", mage), ("lab", lab)):
        if tag == "latest" or not re.fullmatch(r"\d+\.\d+\.\d+", tag):
            raise SourceError(
                f"{COMPOSE}: {name} must pin an explicit release tag, found {tag!r}"
            )
    if mage != lab:
        raise SourceError(
            f"{COMPOSE}: memgraph-mage ({mage}) and lab ({lab}) versions differ"
        )
    return mage, lab


def check_graph_endpoints(root: Path = ROOT) -> str:
    port = bolt_port(root)
    lifecycle_bolt = _single(root, LIFECYCLE, r'^DEFAULT_BOLT\s*=\s*"([^"]+)"')
    expected_bolt = f"bolt://127.0.0.1:{port}"
    if lifecycle_bolt != expected_bolt:
        raise SourceError(
            f"{LIFECYCLE}: DEFAULT_BOLT is {lifecycle_bolt!r}, "
            f"{COMPOSE} publishes {expected_bolt!r}"
        )

    for rel in (".mcp.json",):
        path = root / rel
        if not path.is_file():
            continue
        try:
            config = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise SourceError(f"{rel}: invalid JSON: {error}") from error
        server = config.get("mcpServers", {}).get("memgraph")
        if not isinstance(server, dict):
            continue
        url = server.get("env", {}).get("MEMGRAPH_URL", "")
        valid_urls = {f"bolt://localhost:{port}", f"bolt://127.0.0.1:{port}"}
        if url not in valid_urls:
            raise SourceError(
                f"{rel}: MEMGRAPH_URL is {url!r}, expected one of {sorted(valid_urls)}"
            )
    return port


def _count_csv_rows(path: Path, expected_fields: list[str]) -> int:
    try:
        with path.open(newline="", encoding="utf-8") as stream:
            reader = csv.DictReader(stream)
            if reader.fieldnames != expected_fields:
                raise SourceError(
                    f"{path}: header {reader.fieldnames}; expected {expected_fields}"
                )
            return sum(1 for _ in reader)
    except OSError as error:
        raise SourceError(f"cannot read {path}: {error}") from error


def _check_projection_row(
    root: Path,
    row: dict[str, Any],
    images: dict[str, FirmwareImage],
    expected_ghidra: str,
    seen: set[str],
) -> str:
    program_id = row.get("program_id")
    if not isinstance(program_id, str) or program_id in seen:
        raise SourceError(f"{LOCKS}: missing or duplicate program_id {program_id!r}")
    seen.add(program_id)

    if program_id not in images:
        raise SourceError(f"{LOCKS}: {program_id!r} is absent from {REGISTRY}")
    image = images[program_id]
    if image.role != "executable":
        raise SourceError(f"{LOCKS}: {program_id!r} is not executable in {REGISTRY}")
    if row.get("program_sha256") != image.sha256:
        raise SourceError(
            f"{LOCKS}: {program_id} program_sha256 differs from {REGISTRY}"
        )
    if row.get("ghidra_version") != expected_ghidra:
        raise SourceError(
            f"{LOCKS}: {program_id} ghidra_version is {row.get('ghidra_version')!r}, "
            f"{HEADLESS} pins {expected_ghidra!r}"
        )

    prefix = root / image.definitions
    counts = (
        ("reviewed_function_count", ".functions.csv", FUNCTION_SOURCE_FIELDS),
        ("entity_count", ".entities.csv", ENTITY_SOURCE_FIELDS),
        (
            "semantic_relationship_count",
            ".relationships.csv",
            RELATIONSHIP_SOURCE_FIELDS,
        ),
    )
    for field, suffix, expected_header in counts:
        csv_path = prefix.with_suffix(suffix)
        actual = _count_csv_rows(csv_path, expected_header)
        locked = row.get(field)
        if actual != locked:
            raise SourceError(
                f"{LOCKS}: {program_id} {field} is {locked}, "
                f"but {csv_path.relative_to(root)} has {actual} rows"
            )
    return program_id


def check_projection_locks(root: Path = ROOT) -> list[str]:
    expected_ghidra = ghidra_version(root)
    try:
        images = read_registry(root / REGISTRY, root=root)
    except GraphModelError as error:
        raise SourceError(str(error)) from error

    try:
        with (root / LOCKS).open("rb") as stream:
            document = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise SourceError(f"cannot read {LOCKS}: {error}") from error

    rows = document.get("projection")
    if not isinstance(rows, list) or not rows:
        raise SourceError(f"{LOCKS}: projection must be a nonempty table array")

    seen: set[str] = set()
    return [
        _check_projection_row(root, row, images, expected_ghidra, seen) for row in rows
    ]


def check_ci_ghidra_pin(root: Path = ROOT) -> str:
    expected = ghidra_version(root)
    ci_ghidra = _single(root, VERIFY_WORKFLOW, r'^\s*GHIDRA_VERSION:\s*"([^"]+)"\s*$')
    if ci_ghidra != expected:
        raise SourceError(
            f"{VERIFY_WORKFLOW}: GHIDRA_VERSION is {ci_ghidra!r}, "
            f"{HEADLESS} pins {expected!r}"
        )
    return ci_ghidra


def check_mfd_abi(root: Path = ROOT) -> dict[str, int]:
    try:
        return validate_abi(root / MFD_ABI)
    except (AbiError, OSError, tomllib.TOMLDecodeError) as error:
        raise SourceError(f"{MFD_ABI}: {error}") from error


def check_all(root: Path = ROOT) -> SingleSourceSummary:
    mage, _lab = check_memgraph_compose_pins(root)
    port = check_graph_endpoints(root)
    ghidra = ghidra_version(root)
    check_ci_ghidra_pin(root)
    programs = check_projection_locks(root)
    abi = check_mfd_abi(root)
    return {
        "memgraph_version": mage,
        "bolt_port": port,
        "ghidra_version": ghidra,
        "locked_programs": programs,
        "mfd_abi": abi,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="verify all single-source invariants"
    )
    args = parser.parse_args(argv)
    if not args.check:
        parser.error("--check is required")
    try:
        summary = check_all(ROOT)
    except SourceError as error:
        print(f"single-source: FAIL: {error}", file=sys.stderr)
        return 1
    print(
        f"status=PASS memgraph={summary['memgraph_version']} "
        f"bolt_port={summary['bolt_port']} ghidra={summary['ghidra_version']} "
        f"locked_programs={len(summary['locked_programs'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

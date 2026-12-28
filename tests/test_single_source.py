"""Tests for single-source pin, port, and projection-lock consistency checks."""

from __future__ import annotations

from pathlib import Path
import shutil

import pytest

from tools import single_source

ROOT = Path(__file__).resolve().parents[1]


def _copy_owner_files(destination: Path) -> Path:
    files = [
        "tools/memgraph/docker-compose.yml",
        "tools/memgraph/lifecycle.py",
        "tools/memgraph/loader.py",
        "tools/ghidra/headless-analyze.sh",
        ".github/workflows/verify.yml",
        "defs/firmware-images.toml",
        "defs/projection-locks.toml",
        "defs/x2j-app-x2j92044.functions.csv",
        "defs/x2j-app-x2j92044.entities.csv",
        "defs/x2j-app-x2j92044.relationships.csv",
        "defs/x2e-bot-x2ed0001.functions.csv",
        "defs/x2e-bot-x2ed0001.entities.csv",
        "defs/x2e-bot-x2ed0001.relationships.csv",
    ]
    for rel in files:
        target = destination / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, target)
    return destination


def test_single_source_passes_on_repository() -> None:
    summary = single_source.check_all(ROOT)
    assert summary["bolt_port"] == "7688"
    assert summary["memgraph_version"] == "3.11.0"
    assert summary["ghidra_version"] == "12.1.4"
    locked = summary["locked_programs"]
    assert isinstance(locked, list)
    assert "x2j-app-x2j92044" in locked
    assert "x2e-bot-x2ed0001" in locked


def test_single_source_rejects_unpinned_lab_image(tmp_path: Path) -> None:
    repo = _copy_owner_files(tmp_path)
    compose = repo / single_source.COMPOSE
    compose.write_text(
        compose.read_text(encoding="utf-8").replace(
            "memgraph/lab:3.11.0", "memgraph/lab:latest"
        ),
        encoding="utf-8",
    )
    with pytest.raises(single_source.SourceError, match="explicit release tag"):
        single_source.check_memgraph_compose_pins(repo)


def test_single_source_rejects_drifted_bolt_port(tmp_path: Path) -> None:
    repo = _copy_owner_files(tmp_path)
    mcp = repo / ".mcp.json"
    mcp.write_text(
        '{"mcpServers": {"memgraph": {"env": {"MEMGRAPH_URL": "bolt://localhost:7687"}}}}\n',
        encoding="utf-8",
    )
    with pytest.raises(single_source.SourceError, match="MEMGRAPH_URL"):
        single_source.check_graph_endpoints(repo)


def test_single_source_rejects_drifted_ghidra_pin(tmp_path: Path) -> None:
    repo = _copy_owner_files(tmp_path)
    locks = repo / single_source.LOCKS
    locks.write_text(
        locks.read_text(encoding="utf-8").replace(
            'ghidra_version = "12.1.4"', 'ghidra_version = "12.1.2"', 1
        ),
        encoding="utf-8",
    )
    with pytest.raises(single_source.SourceError, match="ghidra_version"):
        single_source.check_projection_locks(repo)


def test_single_source_rejects_csv_row_count_drift(tmp_path: Path) -> None:
    repo = _copy_owner_files(tmp_path)
    entities = repo / "defs" / "x2e-bot-x2ed0001.entities.csv"
    lines = entities.read_text(encoding="utf-8").splitlines()
    entities.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    with pytest.raises(single_source.SourceError, match="entity_count"):
        single_source.check_projection_locks(repo)


def test_single_source_rejects_drifted_ci_ghidra_pin(tmp_path: Path) -> None:
    repo = _copy_owner_files(tmp_path)
    wf = repo / single_source.VERIFY_WORKFLOW
    wf.write_text(
        wf.read_text(encoding="utf-8").replace(
            'GHIDRA_VERSION: "12.1.4"', 'GHIDRA_VERSION: "12.1.2"', 1
        ),
        encoding="utf-8",
    )
    with pytest.raises(single_source.SourceError, match="GHIDRA_VERSION"):
        single_source.check_ci_ghidra_pin(repo)

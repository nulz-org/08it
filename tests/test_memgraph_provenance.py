"""Tests for read-only Memgraph provenance summary, weakest-link, and impact CLI."""

from __future__ import annotations

import csv
import hashlib
import json
from typing import TYPE_CHECKING

import pytest

from tools.memgraph import provenance
from tools.memgraph.model import GraphModelError, preflight

if TYPE_CHECKING:
    from pathlib import Path


def _build_fixture(tmp_path: Path) -> Path:
    (tmp_path / "defs").mkdir()
    (tmp_path / "refs").mkdir()
    (tmp_path / "work" / "export").mkdir(parents=True)
    image = bytes(range(64))
    (tmp_path / "work" / "app.bin").write_bytes(image)
    image_sha = hashlib.sha256(image).hexdigest()
    region_sha = hashlib.sha256(image[:8]).hexdigest()
    report = tmp_path / "refs" / "evidence.json"
    report.write_text(json.dumps({"ok": True}), encoding="utf-8")
    report_sha = hashlib.sha256(report.read_bytes()).hexdigest()

    registry = tmp_path / "defs" / "firmware-images.toml"
    registry.write_text(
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
                "size_bytes = 64",
                f'sha256 = "{image_sha}"',
                'byte_order = "little-endian"',
                "runtime_base = 0x00001000",
                'processor = "Fixture:LE:32:default"',
                'compiler_spec = "default"',
                'ghidra_project = "fixture"',
                'ghidra_program = "app.bin"',
                'ghidra_export = "work/export"',
                'definitions = "defs/fixture-app"',
                "",
            )
        ),
        encoding="utf-8",
    )

    def write_csv(path: Path, header: list[str], rows: list[list[str]]) -> None:
        with path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(header)
            writer.writerows(rows)

    write_csv(
        tmp_path / "work" / "export" / "program.csv",
        [
            "program_name",
            "language_id",
            "compiler_spec_id",
            "image_base",
            "executable_sha256",
        ],
        [["app.bin", "Fixture:LE:32:default", "default", "00000000", image_sha]],
    )
    write_csv(
        tmp_path / "work" / "export" / "funcs.csv",
        ["addr", "name", "size", "is_thunk", "is_external"],
        [["00001000", "FUN_00001000", "8", "false", "false"]],
    )
    write_csv(tmp_path / "work" / "export" / "calls.csv", ["src", "dst"], [])
    write_csv(
        tmp_path / "work" / "export" / "xrefs.csv",
        ["func_addr", "site_addr", "target_addr", "kind", "via_addr"],
        [],
    )
    write_csv(
        tmp_path / "defs" / "fixture-app.functions.csv",
        [
            "addr",
            "name",
            "semantics",
            "contract",
            "confidence",
            "contract_confidence",
            "evidence",
            "contract_evidence",
        ],
        [
            [
                "00001000",
                "entry",
                "Entry function.",
                "Calls nothing.",
                "code",
                "code",
                f"region:00001000+8@{region_sha}",
                f"site:00001000;report:refs/evidence.json@{report_sha}#/ok",
            ]
        ],
    )
    write_csv(
        tmp_path / "defs" / "fixture-app.entities.csv",
        [
            "kind",
            "key",
            "name",
            "numeric_value",
            "path",
            "semantics",
            "confidence",
            "evidence",
        ],
        [
            [
                "Feature",
                "feat-a",
                "Feature A",
                "",
                "",
                "Candidate feature.",
                "candidate",
                "site:00001010",
            ]
        ],
    )
    write_csv(
        tmp_path / "defs" / "fixture-app.relationships.csv",
        [
            "id",
            "src_kind",
            "src_key",
            "type",
            "dst_kind",
            "dst_key",
            "semantics",
            "confidence",
            "evidence",
        ],
        [
            [
                "entry-init-a",
                "Function",
                "00001000",
                "INITIALIZES",
                "Feature",
                "feat-a",
                "Initializes A.",
                "candidate",
                "claim:func/00001000/semantics;claim:entity/Feature/feat-a/semantics",
            ]
        ],
    )
    return registry


def test_provenance_summary_weakest_and_impact(tmp_path: Path) -> None:
    registry = _build_fixture(tmp_path)
    projection = preflight("fixture-app", registry_path=registry, root=tmp_path)

    summary = provenance.summary_report(projection)
    assert summary["claims"] == 4
    assert summary["declared_confidence"] == {"candidate": 2, "code": 2}
    assert summary["evidence_anchors"]["region"] == 1

    weak = provenance.weakest_path(projection, "rel/entry-init-a/semantics")
    assert weak["effective_confidence"] == "candidate"
    assert weak["weakest_claim"] == "rel/entry-init-a/semantics"

    impact = provenance.reverse_impact(projection, "func/00001000/semantics")
    assert impact["direct_dependents"] == ["rel/entry-init-a/semantics"]
    assert impact["transitive_dependents"] == ["rel/entry-init-a/semantics"]

    with pytest.raises(GraphModelError, match="unknown claim id"):
        provenance.weakest_path(projection, "missing/claim")

"""Tests for the parallel `make check` lane orchestrator."""

from __future__ import annotations

from tools import run_checks


def test_build_lanes_default_runs_offline_only():
    offline, preflight = run_checks.build_lanes("uv run python")
    labels = [label for label, _ in offline]
    assert labels == ["compileall", "single-source"]
    assert preflight == []


def test_build_lanes_with_graph_preflight_covers_all_locked_programs():
    offline, preflight = run_checks.build_lanes(
        "uv run python", with_graph_preflight=True
    )
    assert len(offline) == 2
    expected_programs = run_checks.locked_program_ids()
    assert expected_programs
    assert [label for label, _ in preflight] == [
        f"graph-preflight:{program_id}" for program_id in expected_programs
    ]
    for _, argv in preflight:
        assert argv[-1] == "--dry-run"


def test_syntax_validators_pass_on_repository():
    label_json, _, rc_json, out_json, err_json = run_checks.validate_json_files()
    assert label_json == "json-syntax"
    assert rc_json == 0, err_json
    assert "status=PASS" in out_json

    label_toml, _, rc_toml, out_toml, err_toml = run_checks.validate_toml_files()
    assert label_toml == "toml-syntax"
    assert rc_toml == 0, err_toml
    assert "status=PASS" in out_toml

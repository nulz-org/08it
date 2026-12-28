"""Offline tests for 08IT Memgraph compose config, lifecycle, and MCP proxy."""

from __future__ import annotations

from dataclasses import replace
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import threading
import types
from typing import TYPE_CHECKING, Any, Self, cast

import pytest

from tools.memgraph import _lifecycle_io, ingest, lifecycle, loader, mcp_launcher

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_PATH = ROOT / "tools" / "memgraph" / "docker-compose.yml"


def _parse_compose_services(text: str) -> dict[str, str]:
    """Extract top-level service blocks from tools/memgraph/docker-compose.yml."""
    match = re.search(r"^services:\s*$", text, re.MULTILINE)
    assert match is not None, "services: section missing in docker-compose.yml"
    body = text[match.end() :]
    blocks: dict[str, str] = {}
    current: str | None = None
    lines: list[str] = []
    for line in body.splitlines():
        if re.match(r"^[a-zA-Z0-9_-]+:", line):
            break
        service_match = re.match(r"^  ([a-zA-Z0-9_-]+):\s*$", line)
        if service_match:
            if current is not None:
                blocks[current] = "\n".join(lines)
            current = str(service_match.group(1))
            lines = []
        elif current is not None:
            lines.append(line)
    if current is not None:
        blocks[current] = "\n".join(lines)
    return blocks


def _completed(
    argv: Sequence[str],
    *,
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=list(argv),
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _fake_runtime(
    *,
    runner: lifecycle.CommandRunner | None = None,
    probe: lifecycle.BoltProbe | None = None,
    now_value: list[float] | None = None,
    sleeps: list[float] | None = None,
    spawn_watchdog: lifecycle.WatchdogSpawner | None = None,
) -> lifecycle.LifecycleRuntime:
    now_box = [1_700_000_000.0] if now_value is None else now_value
    mono_box = [100.0]
    sleep_log = [] if sleeps is None else sleeps

    def _sleep(sec: float) -> None:
        sleep_log.append(sec)
        mono_box[0] += sec
        now_box[0] += sec

    return lifecycle.LifecycleRuntime(
        runner=_completed if runner is None else runner,
        probe=(lambda _h, _p, _t: True) if probe is None else probe,
        now=lambda: now_box[0],
        monotonic=lambda: mono_box[0],
        sleep=_sleep,
        spawn_watchdog=(lambda _cfg: False)
        if spawn_watchdog is None
        else spawn_watchdog,
        stop_watchdog=lambda _dir: False,
    )


def test_compose_disables_always_on_restart_and_gates_lab_profile() -> None:
    text = COMPOSE_PATH.read_text(encoding="utf-8")
    assert re.search(r"^name:\s*nulz08it-memgraph\s*$", text, re.MULTILINE)
    assert "unless-stopped" not in text
    assert "restart: always" not in text

    services = _parse_compose_services(text)
    assert set(services) == {"memgraph", "lab"}

    memgraph_block = services["memgraph"]
    assert "container_name: nulz08it-memgraph-mage" in memgraph_block
    assert '"127.0.0.1:7688:7687"' in memgraph_block
    assert "--storage-snapshot-on-exit=true" in memgraph_block
    assert re.search(r"^\s+stop_grace_period:\s*60s\s*$", memgraph_block, re.MULTILINE)
    assert re.search(r'^\s+restart:\s*"no"\s*$', memgraph_block, re.MULTILINE)
    assert "profiles:" not in memgraph_block

    lab_block = services["lab"]
    assert "container_name: nulz08it-memgraph-lab" in lab_block
    assert '"127.0.0.1:3101:3000"' in lab_block
    assert re.search(r'^\s+restart:\s*"no"\s*$', lab_block, re.MULTILINE)
    assert re.search(
        r"^\s+profiles:\s*(\[\s*lab\s*\]|\n\s+-\s+lab\s*$)",
        lab_block,
        re.MULTILINE,
    )


def test_parse_bolt_target_and_managed_endpoint_detection() -> None:
    assert lifecycle.parse_bolt_target("bolt://127.0.0.1:7688") == ("127.0.0.1", 7688)
    assert lifecycle.parse_bolt_target("bolt://localhost") == ("localhost", 7687)
    assert lifecycle.is_managed_local_bolt("bolt://127.0.0.1:7688")
    assert lifecycle.is_managed_local_bolt("bolt://localhost:7688")
    assert not lifecycle.is_managed_local_bolt("bolt://127.0.0.1:7687")
    assert not lifecycle.is_managed_local_bolt("bolt://10.0.0.5:7688")
    assert not lifecycle.is_managed_local_bolt("bolt://localhost")

    for bad_uri in ("http://127.0.0.1:7688", "bolt://", "bolt://127.0.0.1:99999"):
        with pytest.raises(lifecycle.LifecycleError):
            lifecycle.parse_bolt_target(bad_uri)


def test_config_from_env_and_validation(tmp_path: Path) -> None:
    assert 1800 <= lifecycle.DEFAULT_IDLE_TIMEOUT_SEC <= 3600

    env = {
        lifecycle.ENV_DOCKER_CONTEXT: "custom-ctx",
        lifecycle.ENV_IDLE_TIMEOUT: "1800",
        lifecycle.ENV_READY_TIMEOUT: "240.5",
        lifecycle.ENV_STATE_DIR: str(tmp_path / "state"),
        lifecycle.ENV_AUTO_START: "false",
    }
    cfg = lifecycle.LifecycleConfig.from_env(env=env)
    assert cfg.docker_context == "custom-ctx"
    assert cfg.idle_timeout_sec == 1800
    assert cfg.ready_timeout_sec == 240.5
    assert cfg.state_dir == tmp_path / "state"
    assert not lifecycle.auto_start_enabled(env)
    assert lifecycle.auto_start_enabled({})

    assert (
        lifecycle.default_docker_context({"DOCKER_CONTEXT": "fallback-ctx"})
        == "fallback-ctx"
    )

    with pytest.raises(lifecycle.LifecycleError, match="integer"):
        lifecycle.LifecycleConfig.from_env(env={lifecycle.ENV_IDLE_TIMEOUT: "abc"})
    with pytest.raises(lifecycle.LifecycleError, match="number"):
        lifecycle.LifecycleConfig.from_env(env={lifecycle.ENV_READY_TIMEOUT: "abc"})
    with pytest.raises(lifecycle.LifecycleError, match="idle_timeout_sec"):
        lifecycle.LifecycleConfig(idle_timeout_sec=-1)
    with pytest.raises(lifecycle.LifecycleError, match="ready_timeout_sec"):
        lifecycle.LifecycleConfig(ready_timeout_sec=0)
    with pytest.raises(lifecycle.LifecycleError, match="ready_poll_sec"):
        lifecycle.LifecycleConfig(ready_poll_sec=0)
    with pytest.raises(lifecycle.LifecycleError, match="stop_timeout_sec"):
        lifecycle.LifecycleConfig(stop_timeout_sec=0)
    with pytest.raises(lifecycle.LifecycleError, match="watchdog_poll_sec"):
        lifecycle.LifecycleConfig(watchdog_poll_sec=0)


def test_probe_bolt_verifies_handshake_protocol() -> None:
    def _serve_once(reply: bytes) -> tuple[int, list[bytes], threading.Thread]:
        received: list[bytes] = []
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = int(server.getsockname()[1])

        def _worker() -> None:
            with server:
                conn, _ = server.accept()
                with conn:
                    data = conn.recv(20)
                    received.append(data)
                    if reply:
                        conn.sendall(reply)

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        return port, received, thread

    ok_port, ok_req, ok_thread = _serve_once(b"\x00\x00\x03\x04")
    assert lifecycle.probe_bolt("127.0.0.1", ok_port, timeout_sec=1.0)
    ok_thread.join(timeout=2.0)
    assert ok_req and ok_req[0].startswith(b"\x60\x60\xb0\x17")
    assert len(ok_req[0]) == 20

    zero_port, _, zero_thread = _serve_once(b"\x00\x00\x00\x00")
    assert not lifecycle.probe_bolt("127.0.0.1", zero_port, timeout_sec=1.0)
    zero_thread.join(timeout=2.0)

    eof_port, _, eof_thread = _serve_once(b"")
    assert not lifecycle.probe_bolt("127.0.0.1", eof_port, timeout_sec=1.0)
    eof_thread.join(timeout=2.0)


def test_ensure_running_cold_start_waits_for_bolt_and_arms_watchdog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_lifecycle_io, "docker_executable", lambda: "/usr/bin/docker")
    commands: list[list[str]] = []
    probes = iter([False, False, False, True])
    sleeps: list[float] = []
    spawned_configs: list[lifecycle.LifecycleConfig] = []

    def _runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        commands.append(list(argv))
        if "inspect" in argv:
            return _completed(argv, stdout="true\t2026-12-27T17:01:36.000000000Z\n")
        return _completed(argv)

    def _spawn(cfg: lifecycle.LifecycleConfig) -> bool:
        spawned_configs.append(cfg)
        return True

    cfg = lifecycle.LifecycleConfig(
        compose_file=COMPOSE_PATH,
        state_dir=tmp_path / "state",
        docker_context="desktop-linux",
        idle_timeout_sec=1800,
        ready_timeout_sec=10.0,
        ready_poll_sec=0.5,
    )
    rt = _fake_runtime(
        runner=_runner,
        probe=lambda _h, _p, _t: next(probes),
        now_value=[1_700_000_500.0],
        sleeps=sleeps,
        spawn_watchdog=_spawn,
    )

    res = lifecycle.ensure_running(cfg, source="loader", runtime=rt)
    assert res.started is True
    assert res.managed is True
    assert res.watchdog_spawned is True
    assert res.last_used_epoch == 1_700_000_501.0
    assert res.container_started_at_epoch == pytest.approx(1_798_390_896.0, abs=1.0)
    assert lifecycle.read_last_used(cfg.state_dir) == 1_700_000_501.0
    assert sleeps == [0.5, 0.5]
    assert len(spawned_configs) == 1
    assert commands[0] == [
        "/usr/bin/docker",
        "--context",
        "desktop-linux",
        "compose",
        "-f",
        str(COMPOSE_PATH),
        "up",
        "-d",
        "memgraph",
    ]
    assert "inspect" in commands[1]


def test_ensure_running_warm_start_skips_compose_and_updates_timestamp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_lifecycle_io, "docker_executable", lambda: "/usr/bin/docker")
    commands: list[list[str]] = []

    def _runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        commands.append(list(argv))
        return _completed(argv, stdout="true\t2026-12-27T17:01:36.000000000Z\n")

    cfg = lifecycle.LifecycleConfig(
        compose_file=COMPOSE_PATH,
        state_dir=tmp_path / "state",
        docker_context="desktop-linux",
        idle_timeout_sec=0,
    )
    rt = _fake_runtime(
        runner=_runner,
        probe=lambda _h, _p, _t: True,
        now_value=[1_700_001_000.0],
        spawn_watchdog=lambda _cfg: True,
    )

    res = lifecycle.ensure_running(cfg, source="mcp", runtime=rt)
    assert res.started is False
    assert res.managed is True
    assert res.watchdog_spawned is False
    assert res.container_started_at_epoch == pytest.approx(1_798_390_896.0, abs=1.0)
    assert all("compose" not in cmd for cmd in commands)
    assert lifecycle.read_last_used(cfg.state_dir) == 1_700_001_000.0


def test_ensure_running_with_lab_and_unmanaged_bolt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_lifecycle_io, "docker_executable", lambda: "/usr/bin/docker")
    commands: list[list[str]] = []

    cfg_lab = lifecycle.LifecycleConfig(
        compose_file=COMPOSE_PATH,
        state_dir=tmp_path / "state",
        docker_context="desktop-linux",
        idle_timeout_sec=0,
    )
    rt = _fake_runtime(
        runner=lambda argv: (commands.append(list(argv)), _completed(argv))[1],
        probe=lambda _h, _p, _t: True,
    )
    res_lab = lifecycle.ensure_running(cfg_lab, with_lab=True, runtime=rt)
    assert res_lab.started is True
    assert "--profile" in commands[0]
    assert "lab" in commands[0]

    commands.clear()
    cfg_remote = lifecycle.LifecycleConfig(
        bolt="bolt://127.0.0.1:7687",
        state_dir=tmp_path / "state",
        docker_context="desktop-linux",
    )
    res_remote = lifecycle.ensure_running(cfg_remote, runtime=rt)
    assert res_remote.managed is False
    assert res_remote.started is False
    assert commands == []


def test_ensure_running_raises_on_compose_error_or_ready_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_lifecycle_io, "docker_executable", lambda: "/usr/bin/docker")
    cfg = lifecycle.LifecycleConfig(
        compose_file=COMPOSE_PATH,
        state_dir=tmp_path / "state",
        docker_context="desktop-linux",
        ready_timeout_sec=1.5,
        ready_poll_sec=0.5,
    )

    rt_fail = _fake_runtime(
        runner=lambda argv: _completed(argv, returncode=1, stderr="daemon offline"),
        probe=lambda _h, _p, _t: False,
    )
    with pytest.raises(lifecycle.LifecycleError, match="daemon offline"):
        lifecycle.ensure_running(cfg, runtime=rt_fail)

    rt_timeout = _fake_runtime(
        runner=_completed,
        probe=lambda _h, _p, _t: False,
    )
    with pytest.raises(lifecycle.LifecycleError, match="did not become ready"):
        lifecycle.ensure_running(cfg, runtime=rt_timeout)


def test_inspect_container_parses_nanosecond_timestamp_and_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_lifecycle_io, "docker_executable", lambda: "/usr/bin/docker")
    cfg = lifecycle.LifecycleConfig(docker_context="desktop-linux")

    running_state = lifecycle.inspect_container(
        cfg,
        runner=lambda argv: _completed(
            argv, stdout="true\t2026-12-27T17:01:36.123456789Z\n"
        ),
    )
    assert running_state.running is True
    assert running_state.started_at_epoch is not None
    assert abs(running_state.started_at_epoch - 1798390896.123456) < 0.001

    missing_state = lifecycle.inspect_container(
        cfg,
        runner=lambda argv: _completed(
            argv, returncode=1, stderr="Error: No such object: nulz08it-memgraph-mage"
        ),
    )
    assert missing_state == lifecycle.ContainerState(
        running=False, started_at_epoch=None
    )

    with pytest.raises(lifecycle.LifecycleError, match="docker inspect failed"):
        lifecycle.inspect_container(
            cfg,
            runner=lambda argv: _completed(
                argv, returncode=1, stderr="Cannot connect to the Docker daemon"
            ),
        )


def test_stop_if_idle_handles_active_fresh_start_expired_and_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_lifecycle_io, "docker_executable", lambda: "/usr/bin/docker")
    state_dir = tmp_path / "state"
    cfg = lifecycle.LifecycleConfig(
        compose_file=COMPOSE_PATH,
        state_dir=state_dir,
        docker_context="desktop-linux",
        idle_timeout_sec=1800,
        stop_timeout_sec=60,
    )

    disabled_cfg = lifecycle.LifecycleConfig(
        compose_file=COMPOSE_PATH,
        state_dir=state_dir,
        docker_context="desktop-linux",
        idle_timeout_sec=0,
    )
    assert (
        lifecycle.stop_if_idle(disabled_cfg, runtime=_fake_runtime()).action
        == "disabled"
    )

    commands: list[list[str]] = []

    def _stopped_runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        commands.append(list(argv))
        return _completed(argv, stdout="false\t0001-01-01T00:00:00Z\n")

    stopped_res = lifecycle.stop_if_idle(
        cfg, runtime=_fake_runtime(runner=_stopped_runner)
    )
    assert stopped_res.action == "already_stopped"
    assert len(commands) == 1

    started_ts = 1_798_390_896.0
    lifecycle.touch_last_used(state_dir, now=started_ts - 36_000.0, source="old")
    commands.clear()

    def _running_runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        commands.append(list(argv))
        if "inspect" in argv:
            if lifecycle.LAB_CONTAINER_NAME in argv:
                return _completed(
                    argv, returncode=1, stderr="Error: No such object: lab"
                )
            return _completed(argv, stdout="true\t2026-12-27T17:01:36.000000000Z\n")
        return _completed(argv)

    active_res = lifecycle.stop_if_idle(
        cfg,
        runtime=_fake_runtime(runner=_running_runner, now_value=[started_ts + 120.0]),
    )
    assert active_res.action == "active"
    assert active_res.idle_sec == pytest.approx(120.0, abs=1.0)
    assert len(commands) == 1

    commands.clear()
    with lifecycle.activity_lease(state_dir):
        assert _lifecycle_io.is_activity_active(state_dir) is True
        leased_res = lifecycle.stop_if_idle(
            cfg,
            runtime=_fake_runtime(
                runner=_running_runner, now_value=[started_ts + 2500.0]
            ),
        )
    assert leased_res.action == "active"
    assert leased_res.idle_sec == 0.0
    assert all("stop" not in cmd for cmd in commands)
    assert _lifecycle_io.is_activity_active(state_dir) is False

    lifecycle.touch_last_used(state_dir, now=started_ts - 36_000.0, source="old")
    commands.clear()
    expired_res = lifecycle.stop_if_idle(
        cfg,
        runtime=_fake_runtime(runner=_running_runner, now_value=[started_ts + 1805.0]),
    )
    assert expired_res.action == "stopped"
    assert expired_res.idle_sec == pytest.approx(1805.0, abs=1.0)
    assert commands[-1] == [
        "/usr/bin/docker",
        "--context",
        "desktop-linux",
        "compose",
        "-f",
        str(COMPOSE_PATH),
        "stop",
        "-t",
        "60",
        "memgraph",
    ]

    commands.clear()

    def _running_with_lab_runner(
        argv: Sequence[str],
    ) -> subprocess.CompletedProcess[str]:
        commands.append(list(argv))
        if "inspect" in argv:
            return _completed(argv, stdout="true\t2026-12-27T17:01:36.000000000Z\n")
        return _completed(argv)

    expired_lab_res = lifecycle.stop_if_idle(
        cfg,
        runtime=_fake_runtime(
            runner=_running_with_lab_runner, now_value=[started_ts + 1805.0]
        ),
    )
    assert expired_lab_res.action == "stopped"
    assert commands[-1] == [
        "/usr/bin/docker",
        "--context",
        "desktop-linux",
        "compose",
        "-f",
        str(COMPOSE_PATH),
        "--profile",
        "lab",
        "stop",
        "-t",
        "60",
    ]


def test_watch_idle_stops_after_idle_and_enforces_single_instance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_lifecycle_io, "docker_executable", lambda: "/usr/bin/docker")
    state_dir = tmp_path / "state"
    base_ts = 1_798_390_896.0
    lifecycle.touch_last_used(state_dir, now=base_ts, source="test")

    cfg = lifecycle.LifecycleConfig(
        compose_file=COMPOSE_PATH,
        state_dir=state_dir,
        docker_context="desktop-linux",
        idle_timeout_sec=100,
        watchdog_poll_sec=40.0,
    )
    sleeps: list[float] = []
    stop_calls: list[list[str]] = []

    def _runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        if "inspect" in argv:
            if lifecycle.LAB_CONTAINER_NAME in argv:
                return _completed(argv, returncode=1, stderr="No such object")
            return _completed(argv, stdout="true\t2026-12-27T17:01:36.000000000Z\n")
        stop_calls.append(list(argv))
        return _completed(argv)

    rt = _fake_runtime(
        runner=_runner,
        now_value=[base_ts + 30.0],
        sleeps=sleeps,
    )
    res = lifecycle.watch_idle(cfg, max_iterations=10, runtime=rt)
    assert res.action == "stopped"
    assert sleeps == [40.0, 30.0]
    assert len(stop_calls) == 1
    assert not (state_dir / "watchdog.pid").exists()

    with _lifecycle_io.file_lock(state_dir / "watchdog.lock", blocking=False) as held:
        assert held is True
        assert _lifecycle_io.is_watchdog_running(state_dir) is True
        assert lifecycle.spawn_idle_watchdog(cfg) is False
        dup_res = lifecycle.watch_idle(cfg, max_iterations=2, runtime=rt)
        assert dup_res.action == "active"

    err_sleeps: list[float] = []
    rt_err = _fake_runtime(
        runner=lambda argv: _completed(argv, returncode=1, stderr="daemon down"),
        sleeps=err_sleeps,
    )
    err_res = lifecycle.watch_idle(
        cfg, max_iterations=10, max_consecutive_errors=2, runtime=rt_err
    )
    assert err_res.action == "active"
    assert err_sleeps == [40.0]


def test_status_report_and_cli_touch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(_lifecycle_io, "docker_executable", lambda: "/usr/bin/docker")
    state_dir = tmp_path / "state"
    assert (
        lifecycle.main(["touch", "--state-dir", str(state_dir), "--source", "pytest"])
        == 0
    )
    touch_out = json.loads(capsys.readouterr().out)
    assert touch_out["source"] == "pytest"
    assert isinstance(touch_out["last_used_epoch"], float)

    cfg = lifecycle.LifecycleConfig(
        state_dir=state_dir,
        docker_context="desktop-linux",
        idle_timeout_sec=2700,
    )

    def _runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        if lifecycle.LAB_CONTAINER_NAME in argv:
            return _completed(argv, returncode=1, stderr="No such object")
        return _completed(argv, stdout="true\t2026-12-27T17:01:36.000000000Z\n")

    report = lifecycle.status_report(
        cfg,
        runtime=_fake_runtime(
            runner=_runner,
            probe=lambda _h, _p, _t: True,
            now_value=[touch_out["last_used_epoch"] + 45.0],
        ),
    )
    assert report["container_running"] is True
    assert report["lab_running"] is False
    assert report["bolt_ready"] is True
    assert report["managed"] is True
    assert report["idle_sec"] == 45.0
    assert report["watchdog_running"] is False


def test_watchdog_reconciliation_stop_process_and_status_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_lifecycle_io, "docker_executable", lambda: "/usr/bin/docker")
    state_dir = tmp_path / "state"
    stopped_dirs: list[Path] = []
    spawned_timeouts: list[int] = []

    def _runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        if lifecycle.LAB_CONTAINER_NAME in argv:
            return _completed(argv, returncode=1, stderr="No such object")
        return _completed(argv, stdout="true\t2026-12-27T17:01:36.000000000Z\n")

    rt = replace(
        _fake_runtime(
            runner=_runner,
            probe=lambda _h, _p, _t: True,
            spawn_watchdog=lambda cfg: (
                spawned_timeouts.append(cfg.idle_timeout_sec),
                True,
            )[1],
        ),
        stop_watchdog=lambda sdir: (stopped_dirs.append(sdir), True)[1],
    )

    with _lifecycle_io.file_lock(state_dir / "watchdog.lock", blocking=False):
        _lifecycle_io.write_watchdog_info(
            state_dir, pid=424242, idle_timeout_sec=2700, started_at_epoch=100.0
        )

        # status_report must surface the active watchdog's timeout, not caller default.
        report = lifecycle.status_report(
            lifecycle.LifecycleConfig(
                state_dir=state_dir,
                docker_context="desktop-linux",
                idle_timeout_sec=900,
            ),
            runtime=rt,
        )
        assert report["watchdog_running"] is True
        assert report["watchdog_pid"] == 424242
        assert report["idle_timeout_sec"] == 2700
        assert report["activity_active"] is False

        # Same timeout keeps existing watchdog running.
        same_res = lifecycle.ensure_running(
            lifecycle.LifecycleConfig(
                state_dir=state_dir,
                docker_context="desktop-linux",
                idle_timeout_sec=2700,
            ),
            runtime=rt,
        )
        assert same_res.watchdog_spawned is False
        assert stopped_dirs == []
        assert spawned_timeouts == []

        # Changed timeout stops old watchdog and spawns new one.
        changed_res = lifecycle.ensure_running(
            lifecycle.LifecycleConfig(
                state_dir=state_dir,
                docker_context="desktop-linux",
                idle_timeout_sec=900,
            ),
            runtime=rt,
        )
        assert changed_res.watchdog_spawned is True
        assert stopped_dirs == [state_dir]
        assert spawned_timeouts == [900]

        # --no-watchdog (spawn_watchdog=False) stops running watchdog.
        stopped_dirs.clear()
        spawned_timeouts.clear()
        no_wd_res = lifecycle.ensure_running(
            lifecycle.LifecycleConfig(
                state_dir=state_dir,
                docker_context="desktop-linux",
                idle_timeout_sec=2700,
            ),
            spawn_watchdog=False,
            runtime=rt,
        )
        assert no_wd_res.watchdog_spawned is False
        assert stopped_dirs == [state_dir]
        assert spawned_timeouts == []

        # --idle-timeout 0 stops running watchdog.
        stopped_dirs.clear()
        zero_res = lifecycle.ensure_running(
            lifecycle.LifecycleConfig(
                state_dir=state_dir,
                docker_context="desktop-linux",
                idle_timeout_sec=0,
            ),
            runtime=rt,
        )
        assert zero_res.watchdog_spawned is False
        assert stopped_dirs == [state_dir]

        # stop_memgraph also stops running watchdog after stopping container.
        stopped_dirs.clear()
        lifecycle.stop_memgraph(
            lifecycle.LifecycleConfig(
                state_dir=state_dir,
                docker_context="desktop-linux",
            ),
            runtime=rt,
        )
        assert stopped_dirs == [state_dir]

    # Without watchdog.lock held, stop_watchdog_process refuses to signal stale PID.
    assert _lifecycle_io.stop_watchdog_process(state_dir) is False

    # Real child process holding watchdog.lock using WatchdogSignalState exits promptly on SIGTERM.
    holder_script = (
        "import os, sys, time\n"
        "from pathlib import Path\n"
        "from tools.memgraph import _lifecycle_io\n"
        "sdir = Path(sys.argv[1])\n"
        "sig = _lifecycle_io.WatchdogSignalState()\n"
        "sig.install()\n"
        "with _lifecycle_io.file_lock(_lifecycle_io.watchdog_lock_file(sdir)):\n"
        "    _lifecycle_io.write_watchdog_info(\n"
        "        sdir, pid=os.getpid(), idle_timeout_sec=600, started_at_epoch=1.0\n"
        "    )\n"
        "    print('ready', flush=True)\n"
        "    sig.sleep(time.sleep, 30.0)\n"
    )
    holder = subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", holder_script, str(state_dir)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None
        assert holder.stdout.readline().strip() == "ready"
        assert _lifecycle_io.is_watchdog_running(state_dir) is True
        assert _lifecycle_io.stop_watchdog_process(state_dir, timeout_sec=3.0) is True
        assert holder.wait(timeout=3.0) == 0
        assert _lifecycle_io.is_watchdog_running(state_dir) is False
    finally:
        if holder.poll() is None:
            holder.kill()
            holder.wait()


def _install_fake_neo4j(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeDriver:
        def verify_connectivity(self) -> None:
            pass

        def session(self) -> _FakeDriver:
            return self

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

        def close(self) -> None:
            pass

    fake_neo4j = types.ModuleType("neo4j")

    class _FakeGraphDatabase:
        @staticmethod
        def driver(_bolt: str, *, auth: tuple[str, str]) -> _FakeDriver:
            assert auth == ("", "")
            return _FakeDriver()

    cast("Any", fake_neo4j).GraphDatabase = _FakeGraphDatabase
    monkeypatch.setitem(sys.modules, "neo4j", fake_neo4j)


def test_loader_wires_auto_start_and_refreshes_last_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ensure_calls: list[tuple[str, str]] = []
    touch_calls: list[tuple[Path, str]] = []
    lease_seen_active: list[bool] = []
    state_dir = tmp_path / "state"
    mono_box = [100.0]

    _install_fake_neo4j(monkeypatch)
    monkeypatch.setenv(lifecycle.ENV_STATE_DIR, str(state_dir))
    monkeypatch.setattr(loader.time, "monotonic", lambda: mono_box[0])
    monkeypatch.setattr(loader, "_run_indexes", lambda _s: None)

    def _fake_load_structure(
        _s: object,
        _p: object,
        _b: int,
        *,
        heartbeat: Callable[[], None] | None = None,
    ) -> None:
        lease_seen_active.append(_lifecycle_io.is_activity_active(state_dir))
        if heartbeat is not None:
            heartbeat()
            mono_box[0] += 35.0
            heartbeat()

    monkeypatch.setattr(loader, "_load_structure", _fake_load_structure)
    monkeypatch.setattr(
        loader, "_load_semantics", lambda _s, _p, _b, *, heartbeat=None: None
    )
    monkeypatch.setattr(
        loader, "audit_live_projection", lambda _s, _p: {"functions": 1}
    )

    def _fake_ensure(
        cfg: lifecycle.LifecycleConfig, *, source: str
    ) -> lifecycle.EnsureResult:
        ensure_calls.append((cfg.bolt, source))
        return lifecycle.EnsureResult(
            bolt=cfg.bolt,
            started=True,
            managed=True,
            last_used_epoch=1.0,
            watchdog_spawned=True,
        )

    def _fake_touch(sdir: Path, *, source: str) -> float:
        touch_calls.append((sdir, source))
        return 2.0

    monkeypatch.setattr(loader, "ensure_running", _fake_ensure)
    monkeypatch.setattr(loader, "touch_last_used", _fake_touch)

    counts = loader.load_projection(cast("Any", object()))
    assert counts == {"functions": 1}
    assert ensure_calls == [(lifecycle.DEFAULT_BOLT, "loader")]
    assert touch_calls == [(state_dir, "loader")] * 3
    assert lease_seen_active == [True]
    assert _lifecycle_io.is_activity_active(state_dir) is False

    ensure_calls.clear()
    touch_calls.clear()
    lease_seen_active.clear()
    loader.load_projection(cast("Any", object()), auto_start=False)
    assert ensure_calls == []
    assert touch_calls == [(state_dir, "loader")] * 3
    assert lease_seen_active == [True]
    assert _lifecycle_io.is_activity_active(state_dir) is False

    ensure_calls.clear()
    touch_calls.clear()
    lease_seen_active.clear()
    loader.load_projection(cast("Any", object()), bolt="bolt://127.0.0.1:7687")
    assert ensure_calls == []
    assert touch_calls == []
    assert lease_seen_active == [False]

    def _fail_ensure(
        _cfg: lifecycle.LifecycleConfig, *, source: str
    ) -> lifecycle.EnsureResult:
        raise lifecycle.LifecycleError("docker unavailable")

    monkeypatch.setattr(loader, "ensure_running", _fail_ensure)
    with pytest.raises(loader.GraphLoadError, match="Memgraph auto-start failed"):
        loader.load_projection(cast("Any", object()))


def test_ingest_parser_accepts_lifecycle_flags() -> None:
    args = ingest.build_parser().parse_args(
        ["x2j-app-x2j92044", "--no-auto-start", "--idle-timeout", "900"]
    )
    assert args.no_auto_start is True
    assert args.idle_timeout == 900


def test_mcp_launcher_inspects_jsonrpc_frames() -> None:
    init_info = mcp_launcher.inspect_jsonrpc_line(
        b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n'
    )
    assert init_info.has_initialize and init_info.initialize_id == 1
    assert not init_info.is_tool_call

    list_info = mcp_launcher.inspect_jsonrpc_line(
        b'{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
    )
    assert not list_info.is_tool_call

    call_info = mcp_launcher.inspect_jsonrpc_line(
        b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_cypher_query"}}\n'
    )
    assert call_info.is_tool_call and call_info.tool_call_ids == (3,)

    batch_info = mcp_launcher.inspect_jsonrpc_line(
        b'[{"jsonrpc":"2.0","id":4,"method":"tools/call"},{"jsonrpc":"2.0","id":5,"method":"tools/list"}]\n'
    )
    assert batch_info.is_batch is True
    assert batch_info.is_tool_call and batch_info.tool_call_ids == (4,)
    assert batch_info.request_ids == (4, 5)


def test_mcp_launcher_restarts_after_idle_or_external_restart(
    tmp_path: Path,
) -> None:

    fake_server = tmp_path / "fake_mcp_server.py"
    fake_server.write_text(
        "import json, os, sys\n"
        "inits = 0\n"
        "for raw in sys.stdin:\n"
        "    msg = json.loads(raw)\n"
        "    method = msg.get('method')\n"
        "    if method == 'initialize':\n"
        "        inits += 1\n"
        "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'pid': os.getpid(), 'inits': inits}}\n"
        "        sys.stdout.write(json.dumps(out) + '\\n')\n"
        "        sys.stdout.flush()\n"
        "    elif method == 'ping':\n"
        "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'pong': True}}\n"
        "        sys.stdout.write(json.dumps(out) + '\\n')\n"
        "        sys.stdout.flush()\n"
        "    elif method == 'tools/list':\n"
        "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'tools': ['run_cypher_query'], 'pid': os.getpid()}}\n"
        "        sys.stdout.write(json.dumps(out) + '\\n')\n"
        "        sys.stdout.flush()\n"
        "    elif method == 'tools/call':\n"
        "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'pid': os.getpid(), 'inits': inits}}\n"
        "        sys.stdout.write(json.dumps(out) + '\\n')\n"
        "        sys.stdout.flush()\n",
        encoding="utf-8",
    )

    ensure_events: list[str] = []
    touch_events: list[tuple[Path, str]] = []
    ensure_outcomes = iter(
        [
            lifecycle.EnsureResult(
                lifecycle.DEFAULT_BOLT, True, True, 1.0, True, 1000.0
            ),
            lifecycle.EnsureResult(
                lifecycle.DEFAULT_BOLT, False, True, 2.0, False, 1000.0
            ),
            lifecycle.EnsureResult(
                lifecycle.DEFAULT_BOLT, True, True, 3.0, True, 2000.0
            ),
            # External restart: started=False but container_started_at_epoch changed.
            lifecycle.EnsureResult(
                lifecycle.DEFAULT_BOLT, False, True, 4.0, False, 3000.0
            ),
            lifecycle.LifecycleError("Docker Desktop stopped"),
            lifecycle.LifecycleError("Docker Desktop stopped"),
        ]
    )

    def _fake_ensure(cfg: lifecycle.LifecycleConfig) -> lifecycle.EnsureResult:
        ensure_events.append(cfg.bolt)
        outcome = next(ensure_outcomes)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def _fake_touch(sdir: Path, src: str) -> float:
        touch_events.append((sdir, src))
        return 0.0

    requests: list[object] = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "a"}},
        {"jsonrpc": "2.0", "id": 10, "method": "ping"},
        {"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "b"}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "c"}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "d"}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "e"}},
        [
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "f"},
            },
            {"jsonrpc": "2.0", "id": 9, "method": "tools/list"},
        ],
    ]
    in_bytes = "".join(json.dumps(req) + "\n" for req in requests).encode("utf-8")
    out_buf = io.BytesIO()

    cfg = lifecycle.LifecycleConfig(state_dir=tmp_path / "state")
    proxy = mcp_launcher.McpStdioProxy(
        [sys.executable, str(fake_server)],
        cfg,
        env={},
        options=mcp_launcher.ProxyOptions(
            ensure_fn=_fake_ensure,
            touch_fn=_fake_touch,
        ),
    )
    rc = proxy.run(in_stream=io.BytesIO(in_bytes), out_stream=out_buf)
    assert rc == 0
    assert len(ensure_events) == 6
    # Only the 4 completed tools/call responses trigger completion touches (not ping/tools/list).
    assert len(touch_events) == 4

    parsed_lines = [
        json.loads(line)
        for line in out_buf.getvalue().decode("utf-8").splitlines()
        if line.strip()
    ]
    batch_responses = [item for item in parsed_lines if isinstance(item, list)]
    single_responses = [item for item in parsed_lines if isinstance(item, dict)]
    by_id = {resp["id"]: resp["result"] for resp in single_responses}
    assert sorted(by_id) == [1, 2, 3, 4, 5, 6, 7, 10, 11]
    pid1 = by_id[1]["pid"]
    assert by_id[2]["pid"] == pid1
    assert by_id[3]["pid"] == pid1
    assert by_id[4]["pid"] == pid1
    pid2 = by_id[5]["pid"]
    assert pid2 != pid1
    assert by_id[5]["inits"] == 1
    pid3 = by_id[6]["pid"]
    assert pid3 != pid2
    assert by_id[6]["inits"] == 1
    assert by_id[7]["isError"] is True
    assert "Docker Desktop stopped" in by_id[7]["content"][0]["text"]

    # Batch LifecycleError returns errors for EVERY request ID in the batch.
    assert len(batch_responses) == 1
    batch_by_id = {resp["id"]: resp for resp in batch_responses[0]}
    assert sorted(batch_by_id) == [8, 9]
    assert batch_by_id[8]["result"]["isError"] is True
    assert batch_by_id[9]["error"]["code"] == -32000


def test_mcp_launcher_no_auto_start_tracks_only_tool_calls(tmp_path: Path) -> None:
    fake_server = tmp_path / "fake_mcp_server.py"
    fake_server.write_text(
        "import json, sys\n"
        "for raw in sys.stdin:\n"
        "    msg = json.loads(raw)\n"
        "    if 'id' in msg:\n"
        "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'ok': True}}\n"
        "        sys.stdout.write(json.dumps(out) + '\\n')\n"
        "        sys.stdout.flush()\n",
        encoding="utf-8",
    )
    touch_events: list[tuple[Path, str]] = []
    no_auto_requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "a"}},
        {"jsonrpc": "2.0", "id": 5, "method": "ping"},
    ]
    no_auto_in = "".join(json.dumps(r) + "\n" for r in no_auto_requests).encode("utf-8")
    no_auto_out = io.BytesIO()
    no_auto_proxy = mcp_launcher.McpStdioProxy(
        [sys.executable, str(fake_server)],
        lifecycle.LifecycleConfig(state_dir=tmp_path / "state"),
        env={},
        options=mcp_launcher.ProxyOptions(
            auto_start=False,
            touch_fn=lambda sdir, src: (touch_events.append((sdir, src)), 0.0)[1],
        ),
    )
    assert (
        no_auto_proxy.run(in_stream=io.BytesIO(no_auto_in), out_stream=no_auto_out) == 0
    )
    # 1 touch on tools/call start + 1 touch on tools/call completion (none for ping/tools/list).
    assert len(touch_events) == 2


def test_mcp_launcher_bolt_override_and_handshake_failure_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured_env: dict[str, str] = {}

    class _FakeProxy:
        def __init__(
            self,
            _command: Sequence[str],
            config: lifecycle.LifecycleConfig,
            *,
            env: dict[str, str],
            options: mcp_launcher.ProxyOptions | None = None,
        ) -> None:
            assert config.bolt == "bolt://127.0.0.1:7699"
            captured_env.update(env)

        def run(self) -> int:
            return 0

    monkeypatch.setenv("MEMGRAPH_URL", "bolt://localhost:7688")
    monkeypatch.setattr(mcp_launcher, "McpStdioProxy", _FakeProxy)
    rc = mcp_launcher.main(["--bolt", "bolt://127.0.0.1:7699", "--", sys.executable])
    monkeypatch.undo()
    assert rc == 0
    assert captured_env["MEMGRAPH_URL"] == "bolt://127.0.0.1:7699"

    # Child that answers first initialize, then exits immediately on restart handshake.
    marker = tmp_path / "spawn_count.txt"
    flaky_server = tmp_path / "flaky_mcp_server.py"
    flaky_server.write_text(
        "import json, sys\n"
        "from pathlib import Path\n"
        f"marker = Path({str(marker)!r})\n"
        "count = int(marker.read_text()) + 1 if marker.exists() else 1\n"
        "marker.write_text(str(count))\n"
        "if count == 2:\n"
        "    sys.exit(1)\n"
        "for raw in sys.stdin:\n"
        "    msg = json.loads(raw)\n"
        "    if 'id' in msg:\n"
        "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'count': count}}\n"
        "        sys.stdout.write(json.dumps(out) + '\\n')\n"
        "        sys.stdout.flush()\n",
        encoding="utf-8",
    )

    outcomes = iter(
        [
            lifecycle.EnsureResult(lifecycle.DEFAULT_BOLT, True, True, 1.0, True),
            lifecycle.EnsureResult(lifecycle.DEFAULT_BOLT, True, True, 2.0, True),
            lifecycle.EnsureResult(lifecycle.DEFAULT_BOLT, False, True, 3.0, False),
        ]
    )
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {}},
    ]
    in_data = "".join(json.dumps(r) + "\n" for r in reqs).encode("utf-8")
    out_buf = io.BytesIO()
    proxy = mcp_launcher.McpStdioProxy(
        [sys.executable, str(flaky_server)],
        lifecycle.LifecycleConfig(state_dir=tmp_path / "state"),
        env={},
        options=mcp_launcher.ProxyOptions(
            handshake_timeout_sec=1.0,
            ensure_fn=lambda _cfg: next(outcomes),
            touch_fn=lambda _dir, _src: 0.0,
        ),
    )
    assert proxy.run(in_stream=io.BytesIO(in_data), out_stream=out_buf) == 0
    responses = {
        resp["id"]: resp["result"]
        for resp in (
            json.loads(line)
            for line in out_buf.getvalue().decode("utf-8").splitlines()
            if line.strip()
        )
    }
    assert responses[2]["count"] == 1
    assert responses[3]["isError"] is True
    assert "handshake" in responses[3]["content"][0]["text"]
    # Proxy recovers cleanly on the next request instead of crashing with _proc=None.
    assert responses[4]["count"] == 3

    # Child that hangs during restart handshake hits handshake_timeout_sec cleanly.
    hanging_marker = tmp_path / "hang_count.txt"
    hanging_server = tmp_path / "hanging_mcp_server.py"
    hanging_server.write_text(
        "import json, sys, time\n"
        "from pathlib import Path\n"
        f"marker = Path({str(hanging_marker)!r})\n"
        "count = int(marker.read_text()) + 1 if marker.exists() else 1\n"
        "marker.write_text(str(count))\n"
        "if count == 2:\n"
        "    time.sleep(10)\n"
        "for raw in sys.stdin:\n"
        "    msg = json.loads(raw)\n"
        "    if 'id' in msg:\n"
        "        out = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'count': count}}\n"
        "        sys.stdout.write(json.dumps(out) + '\\n')\n"
        "        sys.stdout.flush()\n",
        encoding="utf-8",
    )
    hang_outcomes = iter(
        [
            lifecycle.EnsureResult(lifecycle.DEFAULT_BOLT, True, True, 1.0, True),
            lifecycle.EnsureResult(lifecycle.DEFAULT_BOLT, True, True, 2.0, True),
        ]
    )
    hang_reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {}},
    ]
    hang_out = io.BytesIO()
    hang_proxy = mcp_launcher.McpStdioProxy(
        [sys.executable, str(hanging_server)],
        lifecycle.LifecycleConfig(state_dir=tmp_path / "state"),
        env={},
        options=mcp_launcher.ProxyOptions(
            handshake_timeout_sec=0.15,
            ensure_fn=lambda _cfg: next(hang_outcomes),
            touch_fn=lambda _dir, _src: 0.0,
        ),
    )
    assert (
        hang_proxy.run(
            in_stream=io.BytesIO(
                "".join(json.dumps(r) + "\n" for r in hang_reqs).encode("utf-8")
            ),
            out_stream=hang_out,
        )
        == 0
    )
    hang_responses = {
        resp["id"]: resp["result"]
        for resp in (
            json.loads(line)
            for line in hang_out.getvalue().decode("utf-8").splitlines()
            if line.strip()
        )
    }
    assert hang_responses[2]["count"] == 1
    assert hang_responses[3]["isError"] is True
    assert "timed out" in hang_responses[3]["content"][0]["text"]


def test_makefile_graph_targets_and_docker_context_precedence() -> None:
    makefile_text = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert "lifecycle.py up --with-lab --no-watchdog" in makefile_text
    assert "--profile lab down" in makefile_text

    make_bin = shutil.which("make")
    assert make_bin is not None

    def _dry_run(target: str, env_updates: dict[str, str], *extra: str) -> str:
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in {"DOCKER_CONTEXT", "NULZ08IT_MEMGRAPH_DOCKER_CONTEXT"}
        }
        env.update(env_updates)
        res = subprocess.run(  # noqa: S603
            [make_bin, "-n", target, *extra],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return res.stdout

    # NULZ08IT_MEMGRAPH_DOCKER_CONTEXT takes precedence over DOCKER_CONTEXT env.
    up_cmd = _dry_run(
        "graph-up",
        {
            "DOCKER_CONTEXT": "env-fallback",
            "NULZ08IT_MEMGRAPH_DOCKER_CONTEXT": "env-primary",
        },
    )
    assert '--docker-context "env-primary"' in up_cmd

    # Explicit make CLI DOCKER_CONTEXT=... overrides env.
    sync_cmd = _dry_run(
        "graph-sync",
        {"NULZ08IT_MEMGRAPH_DOCKER_CONTEXT": "env-primary"},
        "DOCKER_CONTEXT=cli-override",
    )
    assert 'NULZ08IT_MEMGRAPH_DOCKER_CONTEXT="cli-override"' in sync_cmd

    # make graph-lab-up passes --no-watchdog and respects resolved context.
    lab_cmd = _dry_run(
        "graph-lab-up",
        {"NULZ08IT_MEMGRAPH_DOCKER_CONTEXT": "colima"},
    )
    assert "--with-lab --no-watchdog" in lab_cmd
    assert '--docker-context "colima"' in lab_cmd

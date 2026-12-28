"""On-demand startup, Bolt readiness, and idle auto-stop for 08IT Memgraph."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import contextlib
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import sys
import time
from typing import TYPE_CHECKING, Any, Literal

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.memgraph._lifecycle_io import (
    ENV_AUTO_START,
    ENV_DOCKER_CONTEXT,
    BoltProbe,
    CommandRunner,
    ContainerState,
    LifecycleError,
    WatchdogSignalState,
    activity_lease,
    activity_lock_file,
    auto_start_enabled,
    build_lifecycle_parser,
    default_docker_context,
    docker_prefix,
    file_lock,
    inspect_docker_container,
    is_activity_active,
    is_watchdog_running,
    lifecycle_lock_file,
    parse_bolt_target,
    parse_float_env,
    parse_int_env,
    probe_bolt,
    read_last_used_file,
    read_watchdog_info,
    run_subprocess,
    spawn_detached_process,
    stop_watchdog_process,
    touch_last_used_file,
    watchdog_lock_file,
    watchdog_log_file,
    watchdog_pid_file,
    write_watchdog_info,
)

__all__ = [
    "CONTAINER_NAME",
    "DEFAULT_BOLT",
    "DEFAULT_IDLE_TIMEOUT_SEC",
    "DEFAULT_READY_TIMEOUT_SEC",
    "ENV_AUTO_START",
    "ENV_DOCKER_CONTEXT",
    "ENV_IDLE_TIMEOUT",
    "ENV_READY_TIMEOUT",
    "ENV_STATE_DIR",
    "LAB_CONTAINER_NAME",
    "BoltProbe",
    "CommandRunner",
    "ContainerState",
    "EnsureResult",
    "IdleStopResult",
    "LifecycleConfig",
    "LifecycleError",
    "LifecycleRuntime",
    "WatchdogSpawner",
    "WatchdogStopper",
    "activity_lease",
    "auto_start_enabled",
    "build_compose_command",
    "default_docker_context",
    "default_runtime",
    "ensure_running",
    "inspect_container",
    "is_managed_local_bolt",
    "main",
    "parse_bolt_target",
    "probe_bolt",
    "read_last_used",
    "spawn_idle_watchdog",
    "status_report",
    "stop_if_idle",
    "stop_memgraph",
    "touch_last_used",
    "wait_for_bolt_ready",
    "watch_idle",
]

if TYPE_CHECKING:
    import argparse
    from collections.abc import Mapping

MEMGRAPH_DIR = Path(__file__).resolve().parent
COMPOSE_FILE = MEMGRAPH_DIR / "docker-compose.yml"
DEFAULT_BOLT = "bolt://127.0.0.1:7688"
CONTAINER_NAME = "nulz08it-memgraph-mage"
LAB_CONTAINER_NAME = "nulz08it-memgraph-lab"
MEMGRAPH_SERVICE = "memgraph"
LAB_PROFILE = "lab"
DEFAULT_STATE_DIR = MEMGRAPH_DIR / "data" / "lifecycle"

DEFAULT_IDLE_TIMEOUT_SEC = 2700
DEFAULT_READY_TIMEOUT_SEC = 180.0
DEFAULT_READY_POLL_SEC = 0.5
DEFAULT_STOP_TIMEOUT_SEC = 60
DEFAULT_WATCHDOG_POLL_SEC = 30.0
DEFAULT_WATCHDOG_MAX_ERRORS = 3

ENV_IDLE_TIMEOUT = "NULZ08IT_MEMGRAPH_IDLE_TIMEOUT_SEC"
ENV_READY_TIMEOUT = "NULZ08IT_MEMGRAPH_READY_TIMEOUT_SEC"
ENV_STATE_DIR = "NULZ08IT_MEMGRAPH_STATE_DIR"

_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

WatchdogSpawner = Callable[["LifecycleConfig"], bool]
WatchdogStopper = Callable[[Path], bool]


@dataclass(frozen=True)
class LifecycleConfig:
    """Configuration for the project-scoped Memgraph lifecycle helper."""

    compose_file: Path = COMPOSE_FILE
    bolt: str = DEFAULT_BOLT
    state_dir: Path = DEFAULT_STATE_DIR
    docker_context: str = ""
    idle_timeout_sec: int = DEFAULT_IDLE_TIMEOUT_SEC
    ready_timeout_sec: float = DEFAULT_READY_TIMEOUT_SEC
    ready_poll_sec: float = DEFAULT_READY_POLL_SEC
    stop_timeout_sec: int = DEFAULT_STOP_TIMEOUT_SEC
    watchdog_poll_sec: float = DEFAULT_WATCHDOG_POLL_SEC

    def __post_init__(self) -> None:
        parse_bolt_target(self.bolt)
        if self.idle_timeout_sec < 0:
            raise LifecycleError(
                f"idle_timeout_sec must be >= 0, got {self.idle_timeout_sec}"
            )
        if self.ready_timeout_sec <= 0:
            raise LifecycleError(
                f"ready_timeout_sec must be > 0, got {self.ready_timeout_sec}"
            )
        if self.ready_poll_sec <= 0:
            raise LifecycleError(
                f"ready_poll_sec must be > 0, got {self.ready_poll_sec}"
            )
        if self.stop_timeout_sec < 1:
            raise LifecycleError(
                f"stop_timeout_sec must be >= 1, got {self.stop_timeout_sec}"
            )
        if self.watchdog_poll_sec <= 0:
            raise LifecycleError(
                f"watchdog_poll_sec must be > 0, got {self.watchdog_poll_sec}"
            )

    @classmethod
    def from_env(
        cls,
        *,
        env: Mapping[str, str] | None = None,
        bolt: str | None = None,
        state_dir: Path | None = None,
        idle_timeout_sec: int | None = None,
    ) -> LifecycleConfig:
        source = os.environ if env is None else env
        resolved_idle = (
            parse_int_env(source, ENV_IDLE_TIMEOUT, DEFAULT_IDLE_TIMEOUT_SEC)
            if idle_timeout_sec is None
            else idle_timeout_sec
        )
        resolved_ready = parse_float_env(
            source, ENV_READY_TIMEOUT, DEFAULT_READY_TIMEOUT_SEC
        )
        env_state = source.get(ENV_STATE_DIR)
        resolved_state = (
            Path(env_state)
            if state_dir is None and env_state is not None and env_state != ""
            else (DEFAULT_STATE_DIR if state_dir is None else state_dir)
        )
        return cls(
            bolt=DEFAULT_BOLT if bolt is None else bolt,
            state_dir=resolved_state,
            docker_context=default_docker_context(source),
            idle_timeout_sec=resolved_idle,
            ready_timeout_sec=resolved_ready,
        )


@dataclass(frozen=True)
class EnsureResult:
    """Outcome of ensuring the managed Memgraph instance is running."""

    bolt: str
    started: bool
    managed: bool
    last_used_epoch: float | None
    watchdog_spawned: bool
    container_started_at_epoch: float | None = None


@dataclass(frozen=True)
class IdleStopResult:
    """Outcome of evaluating idle timeout and stopping Memgraph if expired."""

    action: Literal["stopped", "active", "already_stopped", "disabled"]
    idle_sec: float | None
    idle_timeout_sec: int
    last_used_epoch: float | None


@dataclass(frozen=True)
class LifecycleRuntime:
    """Injectable host hooks for deterministic offline tests."""

    runner: CommandRunner
    probe: BoltProbe
    now: Callable[[], float]
    monotonic: Callable[[], float]
    sleep: Callable[[float], None]
    spawn_watchdog: WatchdogSpawner
    stop_watchdog: WatchdogStopper = stop_watchdog_process


def is_managed_local_bolt(bolt: str, *, managed_port: int | None = None) -> bool:
    host, port = parse_bolt_target(bolt)
    expected_port = (
        parse_bolt_target(DEFAULT_BOLT)[1] if managed_port is None else managed_port
    )
    return host.lower() in _LOCAL_HOSTS and port == expected_port


def build_compose_command(
    config: LifecycleConfig,
    *args: str,
    with_lab: bool = False,
) -> list[str]:
    argv = [*docker_prefix(config.docker_context), "compose", "-f"]
    argv.append(str(config.compose_file))
    if with_lab:
        argv.extend(["--profile", LAB_PROFILE])
    argv.extend(args)
    return argv


def inspect_container(
    config: LifecycleConfig,
    *,
    container_name: str = CONTAINER_NAME,
    runner: CommandRunner = run_subprocess,
) -> ContainerState:
    return inspect_docker_container(
        config.docker_context,
        container_name,
        runner=runner,
    )


def touch_last_used(
    state_dir: Path = DEFAULT_STATE_DIR,
    *,
    now: float | None = None,
    source: str = "manual",
) -> float:
    return touch_last_used_file(state_dir, now=now, source=source)


def read_last_used(state_dir: Path = DEFAULT_STATE_DIR) -> float | None:
    return read_last_used_file(state_dir)


def spawn_idle_watchdog(config: LifecycleConfig) -> bool:
    """Spawn a single detached idle-stop watchdog process if none is active."""
    if config.idle_timeout_sec <= 0 or is_watchdog_running(config.state_dir):
        return False
    argv = [
        sys.executable,
        str(Path(__file__).resolve()),
        "watch",
        "--compose-file",
        str(config.compose_file),
        "--docker-context",
        config.docker_context,
        "--state-dir",
        str(config.state_dir),
        "--idle-timeout",
        str(config.idle_timeout_sec),
        "--poll-interval",
        str(config.watchdog_poll_sec),
        "--stop-timeout",
        str(config.stop_timeout_sec),
    ]
    spawn_detached_process(argv, watchdog_log_file(config.state_dir))
    return True


def default_runtime() -> LifecycleRuntime:
    return LifecycleRuntime(
        runner=run_subprocess,
        probe=probe_bolt,
        now=time.time,
        monotonic=time.monotonic,
        sleep=time.sleep,
        spawn_watchdog=spawn_idle_watchdog,
        stop_watchdog=stop_watchdog_process,
    )


def wait_for_bolt_ready(
    bolt: str,
    *,
    timeout_sec: float = DEFAULT_READY_TIMEOUT_SEC,
    poll_sec: float = DEFAULT_READY_POLL_SEC,
    runtime: LifecycleRuntime | None = None,
) -> None:
    """Wait until the Bolt server answers handshakes or raise LifecycleError."""
    rt = default_runtime() if runtime is None else runtime
    host, port = parse_bolt_target(bolt)
    deadline = rt.monotonic() + timeout_sec
    while True:
        remaining = deadline - rt.monotonic()
        probe_timeout = max(0.1, min(2.0, remaining if remaining > 0 else 0.1))
        if rt.probe(host, port, probe_timeout):
            return
        remaining = deadline - rt.monotonic()
        if remaining <= 0:
            raise LifecycleError(
                f"Memgraph Bolt at {bolt} did not become ready within "
                f"{timeout_sec:.1f}s"
            )
        rt.sleep(min(poll_sec, remaining))


def _reconcile_watchdog(
    cfg: LifecycleConfig,
    *,
    spawn_watchdog: bool,
    runtime: LifecycleRuntime,
) -> bool:
    running = is_watchdog_running(cfg.state_dir)
    if not spawn_watchdog or cfg.idle_timeout_sec <= 0:
        if running:
            runtime.stop_watchdog(cfg.state_dir)
        return False
    if running:
        info = read_watchdog_info(cfg.state_dir)
        if info is None or info.idle_timeout_sec == cfg.idle_timeout_sec:
            return False
        runtime.stop_watchdog(cfg.state_dir)
    return runtime.spawn_watchdog(cfg)


def ensure_running(
    config: LifecycleConfig | None = None,
    *,
    source: str = "client",
    with_lab: bool = False,
    spawn_watchdog: bool = True,
    runtime: LifecycleRuntime | None = None,
) -> EnsureResult:
    """Ensure local project-scoped Memgraph is up, Bolt-ready, and tracked."""
    cfg = LifecycleConfig.from_env() if config is None else config
    rt = default_runtime() if runtime is None else runtime
    if not is_managed_local_bolt(cfg.bolt):
        return EnsureResult(
            bolt=cfg.bolt,
            started=False,
            managed=False,
            last_used_epoch=None,
            watchdog_spawned=False,
            container_started_at_epoch=None,
        )

    host, port = parse_bolt_target(cfg.bolt)
    started = False
    started_at_epoch: float | None = None
    with file_lock(lifecycle_lock_file(cfg.state_dir), blocking=True):
        already_ready = (not with_lab) and rt.probe(host, port, 1.0)
        if not already_ready:
            compose_args = ("up", "-d") if with_lab else ("up", "-d", MEMGRAPH_SERVICE)
            argv = build_compose_command(cfg, *compose_args, with_lab=with_lab)
            result = rt.runner(argv)
            if result.returncode != 0:
                detail = (result.stderr or result.stdout).strip()
                raise LifecycleError(
                    f"docker compose up failed: {detail or result.returncode}"
                )
            wait_for_bolt_ready(
                cfg.bolt,
                timeout_sec=cfg.ready_timeout_sec,
                poll_sec=cfg.ready_poll_sec,
                runtime=rt,
            )
            started = True
        with contextlib.suppress(LifecycleError):
            started_at_epoch = inspect_container(
                cfg, container_name=CONTAINER_NAME, runner=rt.runner
            ).started_at_epoch
        last_used = touch_last_used(cfg.state_dir, now=rt.now(), source=source)

    watchdog_spawned = _reconcile_watchdog(
        cfg, spawn_watchdog=spawn_watchdog, runtime=rt
    )

    return EnsureResult(
        bolt=cfg.bolt,
        started=started,
        managed=True,
        last_used_epoch=last_used,
        watchdog_spawned=watchdog_spawned,
        container_started_at_epoch=started_at_epoch,
    )


def _stop_memgraph_unlocked(
    cfg: LifecycleConfig,
    *,
    with_lab: bool,
    runtime: LifecycleRuntime,
) -> None:
    stop_args = (
        ("stop", "-t", str(cfg.stop_timeout_sec))
        if with_lab
        else ("stop", "-t", str(cfg.stop_timeout_sec), MEMGRAPH_SERVICE)
    )
    argv = build_compose_command(cfg, *stop_args, with_lab=with_lab)
    result = runtime.runner(argv)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise LifecycleError(
            f"docker compose stop failed: {detail or result.returncode}"
        )


def stop_memgraph(
    config: LifecycleConfig | None = None,
    *,
    with_lab: bool = False,
    runtime: LifecycleRuntime | None = None,
) -> None:
    """Gracefully stop Memgraph (triggering --storage-snapshot-on-exit=true)."""
    cfg = LifecycleConfig.from_env() if config is None else config
    rt = default_runtime() if runtime is None else runtime
    with file_lock(lifecycle_lock_file(cfg.state_dir), blocking=True):
        _stop_memgraph_unlocked(cfg, with_lab=with_lab, runtime=rt)
    if is_watchdog_running(cfg.state_dir):
        rt.stop_watchdog(cfg.state_dir)


def _effective_last_used(
    recorded: float | None,
    started_at: float | None,
) -> float | None:
    if recorded is not None and started_at is not None:
        return max(recorded, started_at)
    return recorded if recorded is not None else started_at


def stop_if_idle(
    config: LifecycleConfig | None = None,
    *,
    runtime: LifecycleRuntime | None = None,
) -> IdleStopResult:
    """Stop nulz08it-memgraph-mage cleanly if idle_timeout_sec has elapsed."""
    cfg = LifecycleConfig.from_env() if config is None else config
    rt = default_runtime() if runtime is None else runtime
    if cfg.idle_timeout_sec <= 0:
        return IdleStopResult(
            action="disabled",
            idle_sec=None,
            idle_timeout_sec=cfg.idle_timeout_sec,
            last_used_epoch=read_last_used(cfg.state_dir),
        )

    with file_lock(lifecycle_lock_file(cfg.state_dir), blocking=True):
        state = inspect_container(cfg, container_name=CONTAINER_NAME, runner=rt.runner)
        recorded = read_last_used(cfg.state_dir)
        if not state.running:
            return IdleStopResult(
                action="already_stopped",
                idle_sec=None,
                idle_timeout_sec=cfg.idle_timeout_sec,
                last_used_epoch=recorded,
            )

        current = rt.now()
        effective = _effective_last_used(recorded, state.started_at_epoch)
        if effective is None:
            effective = touch_last_used(
                cfg.state_dir, now=current, source="idle-baseline"
            )
        idle_sec = max(0.0, current - effective)
        if idle_sec < cfg.idle_timeout_sec:
            return IdleStopResult(
                action="active",
                idle_sec=idle_sec,
                idle_timeout_sec=cfg.idle_timeout_sec,
                last_used_epoch=effective,
            )

        with file_lock(
            activity_lock_file(cfg.state_dir), blocking=False, shared=False
        ) as idle_confirmed:
            if not idle_confirmed:
                refreshed = touch_last_used(
                    cfg.state_dir, now=current, source="active-lease"
                )
                return IdleStopResult(
                    action="active",
                    idle_sec=0.0,
                    idle_timeout_sec=cfg.idle_timeout_sec,
                    last_used_epoch=refreshed,
                )
            lab_state = inspect_container(
                cfg, container_name=LAB_CONTAINER_NAME, runner=rt.runner
            )
            _stop_memgraph_unlocked(cfg, with_lab=lab_state.running, runtime=rt)
            return IdleStopResult(
                action="stopped",
                idle_sec=idle_sec,
                idle_timeout_sec=cfg.idle_timeout_sec,
                last_used_epoch=effective,
            )


def watch_idle(
    config: LifecycleConfig | None = None,
    *,
    max_iterations: int | None = None,
    max_consecutive_errors: int = DEFAULT_WATCHDOG_MAX_ERRORS,
    runtime: LifecycleRuntime | None = None,
) -> IdleStopResult:
    """Run the single-instance idle watchdog until Memgraph stops or exits."""
    cfg = LifecycleConfig.from_env() if config is None else config
    rt = default_runtime() if runtime is None else runtime
    if cfg.idle_timeout_sec <= 0:
        return IdleStopResult(
            action="disabled",
            idle_sec=None,
            idle_timeout_sec=cfg.idle_timeout_sec,
            last_used_epoch=read_last_used(cfg.state_dir),
        )

    with file_lock(watchdog_lock_file(cfg.state_dir), blocking=False) as acquired:
        if not acquired:
            return IdleStopResult(
                action="active",
                idle_sec=None,
                idle_timeout_sec=cfg.idle_timeout_sec,
                last_used_epoch=read_last_used(cfg.state_dir),
            )
        return _run_watchdog_loop(
            cfg,
            rt,
            max_iterations=max_iterations,
            max_consecutive_errors=max_consecutive_errors,
        )


def _run_watchdog_loop(
    cfg: LifecycleConfig,
    rt: LifecycleRuntime,
    *,
    max_iterations: int | None,
    max_consecutive_errors: int,
) -> IdleStopResult:
    sig_state = WatchdogSignalState()
    sig_state.install()
    pid_path = watchdog_pid_file(cfg.state_dir)
    write_watchdog_info(
        cfg.state_dir,
        pid=os.getpid(),
        idle_timeout_sec=cfg.idle_timeout_sec,
        started_at_epoch=rt.now(),
    )

    last_result = IdleStopResult(
        action="active",
        idle_sec=None,
        idle_timeout_sec=cfg.idle_timeout_sec,
        last_used_epoch=read_last_used(cfg.state_dir),
    )
    iterations = 0
    consecutive_errors = 0
    try:
        while not sig_state.stop_requested:
            iterations += 1
            try:
                last_result = stop_if_idle(cfg, runtime=rt)
                consecutive_errors = 0
            except LifecycleError as error:
                consecutive_errors += 1
                print(
                    f"[watchdog] idle check failed ({consecutive_errors}/"
                    f"{max_consecutive_errors}): {error}",
                    file=sys.stderr,
                    flush=True,
                )
                if consecutive_errors >= max_consecutive_errors:
                    break
                sleep_sec = cfg.watchdog_poll_sec
            else:
                if last_result.action in {"stopped", "already_stopped", "disabled"}:
                    break
                remaining = max(
                    1.0, cfg.idle_timeout_sec - (last_result.idle_sec or 0.0)
                )
                sleep_sec = min(cfg.watchdog_poll_sec, remaining)

            if max_iterations is not None and iterations >= max_iterations:
                break
            if not sig_state.sleep(rt.sleep, sleep_sec):
                break
    finally:
        with contextlib.suppress(OSError):
            pid_path.unlink()
        sig_state.restore()
    return last_result


def status_report(
    config: LifecycleConfig | None = None,
    *,
    runtime: LifecycleRuntime | None = None,
) -> dict[str, object]:
    """Collect current container, Bolt readiness, idle age, and watchdog status."""
    cfg = LifecycleConfig.from_env() if config is None else config
    rt = default_runtime() if runtime is None else runtime
    host, port = parse_bolt_target(cfg.bolt)
    managed = is_managed_local_bolt(cfg.bolt)
    memgraph_state = inspect_container(
        cfg, container_name=CONTAINER_NAME, runner=rt.runner
    )
    lab_state = inspect_container(
        cfg, container_name=LAB_CONTAINER_NAME, runner=rt.runner
    )
    recorded = read_last_used(cfg.state_dir)
    effective = _effective_last_used(recorded, memgraph_state.started_at_epoch)
    idle_sec = (
        max(0.0, rt.now() - effective)
        if memgraph_state.running and effective is not None
        else None
    )
    watchdog_running = is_watchdog_running(cfg.state_dir)
    watchdog_info = read_watchdog_info(cfg.state_dir) if watchdog_running else None
    effective_idle_timeout = (
        watchdog_info.idle_timeout_sec
        if watchdog_info is not None and watchdog_info.idle_timeout_sec is not None
        else cfg.idle_timeout_sec
    )
    return {
        "bolt": cfg.bolt,
        "managed": managed,
        "bolt_ready": rt.probe(host, port, 1.0),
        "container_running": memgraph_state.running,
        "lab_running": lab_state.running,
        "started_at_epoch": memgraph_state.started_at_epoch,
        "last_used_epoch": effective,
        "idle_sec": None if idle_sec is None else round(idle_sec, 1),
        "idle_timeout_sec": effective_idle_timeout,
        "activity_active": is_activity_active(cfg.state_dir),
        "watchdog_running": watchdog_running,
        "watchdog_pid": None if watchdog_info is None else watchdog_info.pid,
    }


def build_parser() -> argparse.ArgumentParser:
    return build_lifecycle_parser(__doc__)


def _config_from_args(args: argparse.Namespace) -> LifecycleConfig:
    cfg = LifecycleConfig.from_env(
        bolt=args.bolt,
        state_dir=args.state_dir,
        idle_timeout_sec=args.idle_timeout,
    )
    updates: dict[str, Any] = {}
    if args.compose_file is not None:
        updates["compose_file"] = args.compose_file
    if args.docker_context is not None:
        updates["docker_context"] = args.docker_context
    if getattr(args, "ready_timeout", None) is not None:
        updates["ready_timeout_sec"] = args.ready_timeout
    if args.stop_timeout is not None:
        updates["stop_timeout_sec"] = args.stop_timeout
    if getattr(args, "poll_interval", None) is not None:
        updates["watchdog_poll_sec"] = args.poll_interval
    return replace(cfg, **updates) if updates else cfg


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = _config_from_args(args)
        payload: dict[str, object]
        if args.command in {"up", "ensure"}:
            res = ensure_running(
                cfg,
                source=args.source,
                with_lab=args.with_lab,
                spawn_watchdog=not args.no_watchdog,
            )
            payload = {
                "bolt": res.bolt,
                "started": res.started,
                "managed": res.managed,
                "last_used_epoch": res.last_used_epoch,
                "watchdog_spawned": res.watchdog_spawned,
                "container_started_at_epoch": res.container_started_at_epoch,
            }
        elif args.command == "touch":
            ts = touch_last_used(cfg.state_dir, source=args.source)
            payload = {"last_used_epoch": ts, "source": args.source}
        elif args.command == "stop":
            stop_memgraph(cfg, with_lab=args.with_lab)
            payload = {"action": "stopped", "with_lab": args.with_lab}
        elif args.command == "stop-if-idle":
            idle_res = stop_if_idle(cfg)
            payload = {
                "action": idle_res.action,
                "idle_sec": (
                    None if idle_res.idle_sec is None else round(idle_res.idle_sec, 1)
                ),
                "idle_timeout_sec": idle_res.idle_timeout_sec,
                "last_used_epoch": idle_res.last_used_epoch,
            }
        elif args.command == "watch":
            watch_res = watch_idle(cfg)
            payload = {
                "action": watch_res.action,
                "idle_timeout_sec": watch_res.idle_timeout_sec,
            }
        else:
            payload = status_report(cfg)
    except LifecycleError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

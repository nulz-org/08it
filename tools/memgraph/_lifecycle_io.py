"""Low-level Bolt probing, Docker command helpers, and state I/O for 08IT Memgraph."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import contextlib
from dataclasses import dataclass
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

if sys.platform != "win32":
    import fcntl

if TYPE_CHECKING:
    from collections.abc import Generator, Mapping
    from types import FrameType

ENV_DOCKER_CONTEXT = "NULZ08IT_MEMGRAPH_DOCKER_CONTEXT"
ENV_AUTO_START = "NULZ08IT_MEMGRAPH_AUTO_START"
_FALSY_VALUES = frozenset({"0", "false", "no", "off"})

# Bolt handshake magic (0x6060B017) + proposed protocol versions 5.4, 5.0, 4.4, 4.3.
_BOLT_HANDSHAKE = (
    b"\x60\x60\xb0\x17\x00\x00\x04\x05\x00\x00\x00\x05\x00\x00\x04\x04\x00\x00\x03\x04"
)
_FRACTIONAL_SECONDS_RE = re.compile(r"\.(\d+)")
_MISSING_CONTAINER_MARKERS = (
    "no such object",
    "no such container",
    "error: no such",
)

CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
BoltProbe = Callable[[str, int, float], bool]


class LifecycleError(RuntimeError):
    """Memgraph container lifecycle management failed."""


@dataclass(frozen=True)
class ContainerState:
    """Observed Docker container running status and start timestamp."""

    running: bool
    started_at_epoch: float | None


@dataclass(frozen=True)
class WatchdogInfo:
    """Metadata recorded by an active idle-stop watchdog process."""

    pid: int
    idle_timeout_sec: int | None
    started_at_epoch: float | None


def parse_bolt_target(bolt: str) -> tuple[str, int]:
    parsed = urlparse(bolt)
    if parsed.scheme not in {"bolt", "bolt+s", "bolt+ssc", "neo4j", "neo4j+s"}:
        raise LifecycleError(f"unsupported Bolt URI scheme in {bolt!r}")
    if parsed.hostname is None or parsed.hostname == "":
        raise LifecycleError(f"missing host in Bolt URI {bolt!r}")
    try:
        port = 7687 if parsed.port is None else parsed.port
    except ValueError as error:
        raise LifecycleError(f"invalid port in Bolt URI {bolt!r}") from error
    if not (1 <= port <= 65535):
        raise LifecycleError(f"port out of range in Bolt URI {bolt!r}")
    return parsed.hostname, port


def probe_bolt(host: str, port: int, timeout_sec: float = 1.0) -> bool:
    """Return True when a Bolt endpoint completes the protocol handshake."""
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as conn:
            conn.settimeout(timeout_sec)
            conn.sendall(_BOLT_HANDSHAKE)
            reply = bytearray()
            while len(reply) < 4:
                chunk = conn.recv(4 - len(reply))
                if not chunk:
                    return False
                reply.extend(chunk)
    except OSError:
        return False
    return bytes(reply) != b"\x00\x00\x00\x00"


def docker_executable() -> str:
    docker = shutil.which("docker")
    if docker is None:
        raise LifecycleError("docker executable not found in PATH")
    return docker


def docker_prefix(docker_context: str) -> list[str]:
    argv = [docker_executable()]
    if docker_context:
        argv.extend(["--context", docker_context])
    return argv


def run_subprocess(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(  # noqa: S603
            list(argv),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise LifecycleError(f"failed to execute {argv[0]}: {error}") from error


def parse_docker_timestamp(raw: str) -> float | None:
    text = raw.strip()
    if not text or text.startswith("0001-01-01"):
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = _FRACTIONAL_SECONDS_RE.sub(
        lambda match: "." + match.group(1)[:6].ljust(6, "0"),
        text,
        count=1,
    )
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def inspect_docker_container(
    docker_context: str,
    container_name: str,
    *,
    runner: CommandRunner = run_subprocess,
) -> ContainerState:
    argv = [
        *docker_prefix(docker_context),
        "inspect",
        "--format",
        "{{.State.Running}}\t{{.State.StartedAt}}",
        container_name,
    ]
    result = runner(argv)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        if any(marker in detail.lower() for marker in _MISSING_CONTAINER_MARKERS):
            return ContainerState(running=False, started_at_epoch=None)
        raise LifecycleError(
            f"docker inspect failed for {container_name}: {detail or result.returncode}"
        )
    parts = result.stdout.strip().split("\t", maxsplit=1)
    running = parts[0].strip().lower() == "true" if parts else False
    started_at = parse_docker_timestamp(parts[1]) if len(parts) > 1 else None
    return ContainerState(running=running, started_at_epoch=started_at)


@contextlib.contextmanager
def file_lock(
    path: Path,
    *,
    blocking: bool = True,
    shared: bool = False,
) -> Generator[bool, None, None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+", encoding="utf-8") as handle:
        if sys.platform == "win32":  # pragma: no cover - POSIX lock path
            yield True
            return
        lock_op = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
        flags = lock_op if blocking else (lock_op | fcntl.LOCK_NB)
        try:
            fcntl.flock(handle.fileno(), flags)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def state_file(state_dir: Path) -> Path:
    return state_dir / "last-used.json"


def lifecycle_lock_file(state_dir: Path) -> Path:
    return state_dir / "lifecycle.lock"


def activity_lock_file(state_dir: Path) -> Path:
    return state_dir / "activity.lock"


def watchdog_lock_file(state_dir: Path) -> Path:
    return state_dir / "watchdog.lock"


def watchdog_pid_file(state_dir: Path) -> Path:
    return state_dir / "watchdog.pid"


def watchdog_log_file(state_dir: Path) -> Path:
    return state_dir / "watchdog.log"


@contextlib.contextmanager
def activity_lease(state_dir: Path) -> Generator[None, None, None]:
    """Hold a shared POSIX lease that prevents idle auto-stop during active work."""
    with file_lock(activity_lock_file(state_dir), blocking=True, shared=True):
        yield


def is_activity_active(state_dir: Path) -> bool:
    """Return True when any process holds an active Memgraph work lease."""
    lock_path = activity_lock_file(state_dir)
    if not lock_path.exists():
        return False
    with file_lock(lock_path, blocking=False, shared=False) as acquired:
        return not acquired


def _atomic_write_json(target: Path, payload: dict[str, object]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
    encoded = json.dumps(payload, sort_keys=True) + "\n"
    try:
        tmp_path.write_text(encoded, encoding="utf-8")
        tmp_path.replace(target)
    finally:
        with contextlib.suppress(OSError):
            if tmp_path.exists():
                tmp_path.unlink()


def touch_last_used_file(
    state_dir: Path,
    *,
    now: float | None = None,
    source: str = "manual",
) -> float:
    """Atomically record the latest Memgraph activity timestamp."""
    timestamp = time.time() if now is None else float(now)
    _atomic_write_json(
        state_file(state_dir),
        {"last_used_epoch": timestamp, "source": source},
    )
    return timestamp


def read_last_used_file(state_dir: Path) -> float | None:
    """Read the last recorded activity epoch timestamp, or None if unavailable."""
    target = state_file(state_dir)
    if not target.is_file():
        return None
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    raw = payload.get("last_used_epoch")
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    return float(raw)


def is_watchdog_running(state_dir: Path) -> bool:
    lock_path = watchdog_lock_file(state_dir)
    if not lock_path.exists():
        return False
    with file_lock(lock_path, blocking=False) as acquired:
        return not acquired


def write_watchdog_info(
    state_dir: Path,
    *,
    pid: int,
    idle_timeout_sec: int,
    started_at_epoch: float,
) -> None:
    """Atomically record active watchdog PID and timeout metadata."""
    _atomic_write_json(
        watchdog_pid_file(state_dir),
        {
            "pid": pid,
            "idle_timeout_sec": idle_timeout_sec,
            "started_at_epoch": started_at_epoch,
        },
    )


def read_watchdog_info(state_dir: Path) -> WatchdogInfo | None:
    """Read active watchdog metadata, or None when absent or malformed."""
    pid_path = watchdog_pid_file(state_dir)
    if not pid_path.is_file():
        return None
    try:
        payload = json.loads(pid_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    raw_pid = payload.get("pid")
    if isinstance(raw_pid, bool) or not isinstance(raw_pid, int):
        return None
    raw_timeout = payload.get("idle_timeout_sec")
    idle_timeout = (
        raw_timeout
        if not isinstance(raw_timeout, bool) and isinstance(raw_timeout, int)
        else None
    )
    raw_started = payload.get("started_at_epoch")
    started_at = (
        float(raw_started)
        if not isinstance(raw_started, bool) and isinstance(raw_started, (int, float))
        else None
    )
    return WatchdogInfo(
        pid=raw_pid,
        idle_timeout_sec=idle_timeout,
        started_at_epoch=started_at,
    )


def default_docker_context(env: Mapping[str, str] | None = None) -> str:
    source = os.environ if env is None else env
    if ENV_DOCKER_CONTEXT in source:
        return source[ENV_DOCKER_CONTEXT]
    if "DOCKER_CONTEXT" in source:
        return source["DOCKER_CONTEXT"]
    return "desktop-linux" if sys.platform == "darwin" else "default"


def auto_start_enabled(env: Mapping[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    raw = source.get(ENV_AUTO_START)
    if raw is None:
        return True
    return raw.strip().lower() not in _FALSY_VALUES


def parse_int_env(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError as error:
        raise LifecycleError(f"{name} must be an integer, got {raw!r}") from error


def parse_float_env(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError as error:
        raise LifecycleError(f"{name} must be a number, got {raw!r}") from error


def spawn_detached_process(argv: Sequence[str], log_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as log_handle:
        try:
            subprocess.Popen(  # noqa: S603
                list(argv),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=log_handle,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as error:
            raise LifecycleError(f"failed to spawn idle watchdog: {error}") from error


def stop_watchdog_process(state_dir: Path, *, timeout_sec: float = 5.0) -> bool:
    """Stop the lock-verified running watchdog process via SIGTERM."""
    if not is_watchdog_running(state_dir):
        return False
    info = read_watchdog_info(state_dir)
    info_deadline = time.monotonic() + min(0.5, timeout_sec)
    while (
        info is None
        and is_watchdog_running(state_dir)
        and time.monotonic() < info_deadline
    ):
        time.sleep(0.025)
        info = read_watchdog_info(state_dir)
    if info is None or info.pid <= 1 or info.pid == os.getpid():
        return False
    try:
        os.kill(info.pid, signal.SIGTERM)
    except ProcessLookupError:
        return not is_watchdog_running(state_dir)
    except PermissionError as error:
        raise LifecycleError(
            f"cannot stop Memgraph watchdog pid {info.pid}: {error}"
        ) from error

    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if not is_watchdog_running(state_dir):
            return True
        time.sleep(0.05)
    return not is_watchdog_running(state_dir)


class _WatchdogInterruptedError(Exception):
    """Raised from signal handler during idle sleep for immediate clean exit."""


class WatchdogSignalState:
    """Signal handler coordinator that interrupts sleep without aborting I/O."""

    def __init__(self) -> None:
        self.stop_requested = False
        self._in_sleep = False
        self._previous: list[tuple[int, Any]] = []

    def _handle(self, _signum: int, _frame: FrameType | None) -> None:
        self.stop_requested = True
        if self._in_sleep:
            raise _WatchdogInterruptedError

    def install(self) -> None:
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(ValueError, OSError):
                self._previous.append((sig, signal.getsignal(sig)))
                signal.signal(sig, self._handle)

    def restore(self) -> None:
        for sig, handler in self._previous:
            with contextlib.suppress(ValueError, OSError):
                signal.signal(sig, handler)

    def sleep(self, sleep_fn: Callable[[float], None], seconds: float) -> bool:
        self._in_sleep = True
        try:
            if self.stop_requested:
                return False
            sleep_fn(seconds)
        except _WatchdogInterruptedError:
            return False
        finally:
            self._in_sleep = False
        return True


def _add_common_cli_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--compose-file", type=Path, default=None)
    parser.add_argument("--bolt", default=None)
    parser.add_argument("--docker-context", default=None)
    parser.add_argument("--state-dir", type=Path, default=None)
    parser.add_argument("--idle-timeout", type=int, default=None)
    parser.add_argument("--stop-timeout", type=int, default=None)


def build_lifecycle_parser(description: str | None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    subparsers = parser.add_subparsers(dest="command", required=True)

    up_parser = subparsers.add_parser(
        "up",
        aliases=["ensure"],
        help="ensure Memgraph is running, wait for Bolt readiness, and arm watchdog",
    )
    _add_common_cli_args(up_parser)
    up_parser.add_argument("--ready-timeout", type=float, default=None)
    up_parser.add_argument("--source", default="cli")
    up_parser.add_argument("--with-lab", action="store_true")
    up_parser.add_argument("--no-watchdog", action="store_true")

    touch_parser = subparsers.add_parser(
        "touch",
        help="record a fresh Memgraph last-used timestamp",
    )
    _add_common_cli_args(touch_parser)
    touch_parser.add_argument("--source", default="cli")

    stop_parser = subparsers.add_parser(
        "stop",
        help="gracefully stop Memgraph (with snapshot-on-exit)",
    )
    _add_common_cli_args(stop_parser)
    stop_parser.add_argument("--with-lab", action="store_true")

    idle_parser = subparsers.add_parser(
        "stop-if-idle",
        help="stop Memgraph cleanly if idle time has reached --idle-timeout",
    )
    _add_common_cli_args(idle_parser)

    watch_parser = subparsers.add_parser(
        "watch",
        help="run the idle auto-stop watchdog until Memgraph stops",
    )
    _add_common_cli_args(watch_parser)
    watch_parser.add_argument("--poll-interval", type=float, default=None)

    status_parser = subparsers.add_parser(
        "status",
        help="print JSON lifecycle status for nulz08it-memgraph",
    )
    _add_common_cli_args(status_parser)
    return parser

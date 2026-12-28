"""Stdio MCP launcher that auto-starts 08IT Memgraph on tool calls."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import contextlib
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import threading
import time
from typing import TYPE_CHECKING

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.memgraph.lifecycle import (
    DEFAULT_BOLT,
    EnsureResult,
    LifecycleConfig,
    LifecycleError,
    auto_start_enabled,
    ensure_running,
    is_managed_local_bolt,
    touch_last_used,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import IO, BinaryIO

DEFAULT_MCP_COMMAND: tuple[str, ...] = (
    "uv",
    "run",
    "--with",
    "mcp-memgraph",
    "--python",
    "3.11",
    "mcp-memgraph",
)
_CHILD_SHUTDOWN_TIMEOUT_SEC = 5.0
_HANDSHAKE_TIMEOUT_SEC = 30.0

EnsureFn = Callable[[LifecycleConfig], EnsureResult]
TouchFn = Callable[[Path, str], float]


@dataclass(frozen=True)
class JsonRpcInspection:
    """Classification of one newline-delimited JSON-RPC frame from the MCP client."""

    is_batch: bool
    is_tool_call: bool
    request_ids: tuple[object, ...]
    tool_call_ids: tuple[object, ...]
    initialize_id: object | None
    has_initialize: bool
    has_initialized_notification: bool


@dataclass(frozen=True)
class ProxyOptions:
    """Behavior and hook overrides for McpStdioProxy."""

    auto_start: bool = True
    eager: bool = False
    handshake_timeout_sec: float = _HANDSHAKE_TIMEOUT_SEC
    ensure_fn: EnsureFn | None = None
    touch_fn: TouchFn | None = None


def _id_key(request_id: object) -> str:
    return json.dumps(request_id, sort_keys=True, separators=(",", ":"))


def inspect_jsonrpc_line(raw_line: bytes) -> JsonRpcInspection:
    """Inspect a JSON-RPC frame for initialize/tools/call lifecycle hooks."""
    try:
        decoded = json.loads(raw_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return JsonRpcInspection(
            is_batch=False,
            is_tool_call=False,
            request_ids=(),
            tool_call_ids=(),
            initialize_id=None,
            has_initialize=False,
            has_initialized_notification=False,
        )

    is_batch = isinstance(decoded, list)
    messages: list[dict[str, object]]
    if isinstance(decoded, dict):
        messages = [decoded]
    elif isinstance(decoded, list):
        messages = [item for item in decoded if isinstance(item, dict)]
    else:
        return JsonRpcInspection(
            is_batch=False,
            is_tool_call=False,
            request_ids=(),
            tool_call_ids=(),
            initialize_id=None,
            has_initialize=False,
            has_initialized_notification=False,
        )

    request_ids: list[object] = []
    tool_call_ids: list[object] = []
    is_tool_call = False
    initialize_id: object | None = None
    has_initialize = False
    has_initialized_notification = False
    for msg in messages:
        method = msg.get("method")
        if method is not None and "id" in msg:
            request_ids.append(msg["id"])
        if method == "tools/call":
            is_tool_call = True
            if "id" in msg:
                tool_call_ids.append(msg["id"])
        elif method == "initialize" and "id" in msg:
            has_initialize = True
            initialize_id = msg["id"]
        elif method == "notifications/initialized":
            has_initialized_notification = True

    return JsonRpcInspection(
        is_batch=is_batch,
        is_tool_call=is_tool_call,
        request_ids=tuple(request_ids),
        tool_call_ids=tuple(tool_call_ids),
        initialize_id=initialize_id,
        has_initialize=has_initialize,
        has_initialized_notification=has_initialized_notification,
    )


def _extract_response_ids(raw_line: bytes) -> tuple[object, ...]:
    try:
        decoded = json.loads(raw_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return ()
    items = (
        [decoded]
        if isinstance(decoded, dict)
        else (
            [item for item in decoded if isinstance(item, dict)]
            if isinstance(decoded, list)
            else []
        )
    )
    return tuple(
        item["id"]
        for item in items
        if "id" in item and ("result" in item or "error" in item)
    )


def _tool_error_object(request_id: object, message: str) -> dict[str, object]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "content": [{"type": "text", "text": message}],
            "isError": True,
        },
    }


def _jsonrpc_error_object(request_id: object, message: str) -> dict[str, object]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": -32000, "message": message},
    }


def _encode_json_line(payload: object) -> bytes:
    return (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")


def _resolve_child_command(command: Sequence[str]) -> list[str]:
    if not command:
        raise LifecycleError("MCP server command must not be empty")
    executable = command[0]
    if not Path(executable).is_absolute():
        resolved = shutil.which(executable)
        if resolved is None:
            raise LifecycleError(f"MCP command executable not found: {executable!r}")
        executable = resolved
    return [executable, *command[1:]]


def _response_matches_id(raw_line: bytes, expected_id: object) -> bool:
    try:
        decoded = json.loads(raw_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(decoded, dict) and bool(
        "id" in decoded and _id_key(decoded["id"]) == _id_key(expected_id)
    )


def _read_line_with_timeout(
    stream: IO[bytes],
    deadline_mono: float,
) -> bytes | None:
    fd = stream.fileno()
    buf = bytearray()
    while True:
        remaining = deadline_mono - time.monotonic()
        if remaining <= 0:
            return None
        readable, _, _ = select.select([fd], [], [], remaining)
        if not readable:
            return None
        chunk = os.read(fd, 1)
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
        if chunk == b"\n":
            return bytes(buf)


def _await_initialize_reply(
    stream: IO[bytes],
    init_id: object,
    timeout_sec: float,
) -> None:
    deadline = time.monotonic() + timeout_sec
    while True:
        line = _read_line_with_timeout(stream, deadline)
        if line is None:
            raise LifecycleError(
                "timed out waiting for MCP server initialize handshake "
                f"after {timeout_sec:.1f}s"
            )
        if not line:
            raise LifecycleError(
                "MCP server exited before completing initialize handshake"
            )
        if _response_matches_id(line, init_id):
            return


def _terminate_process(proc: subprocess.Popen[bytes]) -> int:
    if proc.stdin is not None:
        with contextlib.suppress(OSError):
            proc.stdin.close()
    try:
        return proc.wait(timeout=_CHILD_SHUTDOWN_TIMEOUT_SEC)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            return proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.wait()


class McpStdioProxy:
    """Line-oriented MCP stdio proxy with on-demand Memgraph startup."""

    def __init__(
        self,
        command: Sequence[str],
        config: LifecycleConfig,
        *,
        env: Mapping[str, str],
        options: ProxyOptions | None = None,
    ) -> None:
        opts = ProxyOptions() if options is None else options
        self._command = _resolve_child_command(command)
        self._config = config
        self._env = dict(env)
        self._auto_start = opts.auto_start
        self._eager = opts.eager
        self._handshake_timeout_sec = opts.handshake_timeout_sec
        self._ensure_fn = (
            (lambda cfg: ensure_running(cfg, source="mcp"))
            if opts.ensure_fn is None
            else opts.ensure_fn
        )
        self._touch_fn = (
            (lambda state_dir, src: touch_last_used(state_dir, source=src))
            if opts.touch_fn is None
            else opts.touch_fn
        )
        self._stdout_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._pump_thread: threading.Thread | None = None
        self._init_line: bytes | None = None
        self._init_id: object | None = None
        self._initialized_line: bytes | None = None
        self._has_executed_tool_call = False
        self._last_container_started_at: float | None = None
        self._pending_requests: dict[str, object] = {}
        self._active_tool_calls: set[str] = set()

    def _spawn_child(self) -> subprocess.Popen[bytes]:
        return subprocess.Popen(  # noqa: S603
            self._command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            env=self._env,
        )

    def _touch_activity(self) -> None:
        if not is_managed_local_bolt(self._config.bolt):
            return
        with contextlib.suppress(LifecycleError, OSError):
            self._touch_fn(self._config.state_dir, "mcp")

    def _start_pump(
        self,
        proc: subprocess.Popen[bytes],
        out_stream: BinaryIO,
    ) -> threading.Thread:
        def _pump() -> None:
            assert proc.stdout is not None
            for line in proc.stdout:
                with self._stdout_lock:
                    out_stream.write(line)
                    out_stream.flush()
                response_ids = _extract_response_ids(line)
                if not response_ids:
                    continue
                completed_tool_call = False
                with self._state_lock:
                    for resp_id in response_ids:
                        key = _id_key(resp_id)
                        self._pending_requests.pop(key, None)
                        if key in self._active_tool_calls:
                            self._active_tool_calls.remove(key)
                            completed_tool_call = True
                if completed_tool_call:
                    self._touch_activity()

        thread = threading.Thread(target=_pump, daemon=True)
        thread.start()
        return thread

    def _stop_child(self) -> int:
        proc = self._proc
        thread = self._pump_thread
        self._proc = None
        self._pump_thread = None
        if proc is None:
            return 0
        rc = _terminate_process(proc)
        if thread is not None:
            thread.join(timeout=2.0)
        return rc

    def _fail_pending_requests(self, out_stream: BinaryIO, message: str) -> None:
        with self._state_lock:
            pending = list(self._pending_requests.items())
            active_tools = set(self._active_tool_calls)
            self._pending_requests.clear()
            self._active_tool_calls.clear()
        if not pending:
            return
        frames = [
            _encode_json_line(
                _tool_error_object(req_id, message)
                if key in active_tools
                else _jsonrpc_error_object(req_id, message)
            )
            for key, req_id in pending
        ]
        with contextlib.suppress(OSError), self._stdout_lock:
            out_stream.writelines(frames)
            out_stream.flush()

    def _restart_child_with_handshake(self, out_stream: BinaryIO) -> None:
        self._stop_child()
        self._fail_pending_requests(
            out_stream,
            f"08IT Memgraph at {self._config.bolt} restarted before request completed",
        )
        proc = self._spawn_child()
        try:
            assert proc.stdin is not None
            assert proc.stdout is not None
            if self._init_line is not None and self._init_id is not None:
                proc.stdin.write(self._init_line)
                proc.stdin.flush()
                _await_initialize_reply(
                    proc.stdout, self._init_id, self._handshake_timeout_sec
                )
            if self._initialized_line is not None:
                proc.stdin.write(self._initialized_line)
                proc.stdin.flush()
        except (LifecycleError, OSError) as error:
            _terminate_process(proc)
            if isinstance(error, LifecycleError):
                raise
            raise LifecycleError(
                f"MCP server initialize handshake failed: {error}"
            ) from error
        self._proc = proc
        self._pump_thread = self._start_pump(proc, out_stream)

    def _write_frame_errors(
        self,
        out_stream: BinaryIO,
        info: JsonRpcInspection,
        error: Exception,
    ) -> None:
        message = f"Failed to start 08IT Memgraph at {self._config.bolt}: {error}"
        print(f"[mcp-launcher] {message}", file=sys.stderr, flush=True)
        if not info.request_ids:
            return
        tool_keys = {_id_key(req_id) for req_id in info.tool_call_ids}
        objects = [
            _tool_error_object(req_id, message)
            if _id_key(req_id) in tool_keys
            else _jsonrpc_error_object(req_id, message)
            for req_id in info.request_ids
        ]
        with self._stdout_lock:
            if info.is_batch:
                out_stream.write(_encode_json_line(objects))
            else:
                out_stream.writelines(_encode_json_line(obj) for obj in objects)
            out_stream.flush()

    def _handle_tool_call(
        self,
        info: JsonRpcInspection,
        writer: BinaryIO,
    ) -> bool:
        if not self._auto_start:
            self._touch_activity()
            self._has_executed_tool_call = True
            return True
        try:
            ensure_res = self._ensure_fn(self._config)
            container_restarted = (
                self._last_container_started_at is not None
                and ensure_res.container_started_at_epoch is not None
                and ensure_res.container_started_at_epoch
                != self._last_container_started_at
            )
            needs_restart = self._proc is None or (
                self._has_executed_tool_call
                and (ensure_res.started or container_restarted)
            )
            if needs_restart:
                self._restart_child_with_handshake(writer)
        except LifecycleError as error:
            self._write_frame_errors(writer, info, error)
            return False
        if ensure_res.container_started_at_epoch is not None:
            self._last_container_started_at = ensure_res.container_started_at_epoch
        self._has_executed_tool_call = True
        return True

    def _ensure_child_ready(
        self,
        info: JsonRpcInspection,
        writer: BinaryIO,
    ) -> bool:
        if self._proc is not None:
            return True
        try:
            self._restart_child_with_handshake(writer)
        except LifecycleError as error:
            self._write_frame_errors(writer, info, error)
            return False
        return True

    def _forward_frame(self, raw_line: bytes, info: JsonRpcInspection) -> bool:
        if info.request_ids or info.tool_call_ids:
            with self._state_lock:
                for req_id in info.request_ids:
                    self._pending_requests[_id_key(req_id)] = req_id
                for tool_id in info.tool_call_ids:
                    self._active_tool_calls.add(_id_key(tool_id))

        assert self._proc is not None
        assert self._proc.stdin is not None
        try:
            self._proc.stdin.write(raw_line)
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError):
            return False
        return True

    def run(
        self,
        in_stream: BinaryIO | None = None,
        out_stream: BinaryIO | None = None,
    ) -> int:
        reader = sys.stdin.buffer if in_stream is None else in_stream
        writer = sys.stdout.buffer if out_stream is None else out_stream
        if self._eager and self._auto_start:
            ensure_res = self._ensure_fn(self._config)
            if ensure_res.container_started_at_epoch is not None:
                self._last_container_started_at = ensure_res.container_started_at_epoch

        proc = self._spawn_child()
        self._proc = proc
        self._pump_thread = self._start_pump(proc, writer)
        try:
            for raw_line in reader:
                info = inspect_jsonrpc_line(raw_line)
                if info.has_initialize:
                    self._init_line = raw_line
                    self._init_id = info.initialize_id
                if info.has_initialized_notification:
                    self._initialized_line = raw_line
                if info.is_tool_call and not self._handle_tool_call(info, writer):
                    continue
                if not self._ensure_child_ready(info, writer):
                    continue
                if not self._forward_frame(raw_line, info):
                    break
        finally:
            rc = self._stop_child()
            self._fail_pending_requests(
                writer,
                f"08IT Memgraph MCP server at {self._config.bolt} exited unexpectedly",
            )
        return rc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bolt", default=None)
    parser.add_argument("--docker-context", default=None)
    parser.add_argument("--state-dir", type=Path, default=None)
    parser.add_argument("--idle-timeout", type=int, default=None)
    parser.add_argument(
        "--eager",
        action="store_true",
        help="start Memgraph immediately on launcher startup instead of first tool call",
    )
    parser.add_argument(
        "--no-auto-start",
        action="store_true",
        help="proxy MCP stdio without starting Docker containers",
    )
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="optional server command override after '--'",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    child_command = list(args.command)
    if child_command and child_command[0] == "--":
        child_command = child_command[1:]
    if not child_command:
        child_command = list(DEFAULT_MCP_COMMAND)

    env = dict(os.environ)
    bolt = args.bolt or env.get("MEMGRAPH_URL") or DEFAULT_BOLT
    env.setdefault("MCP_TRANSPORT", "stdio")
    env["MEMGRAPH_URL"] = bolt
    try:
        config = LifecycleConfig.from_env(
            env=env,
            bolt=bolt,
            state_dir=args.state_dir,
            idle_timeout_sec=args.idle_timeout,
        )
        if args.docker_context is not None:
            config = replace(config, docker_context=args.docker_context)
        proxy = McpStdioProxy(
            child_command,
            config,
            env=env,
            options=ProxyOptions(
                auto_start=(not args.no_auto_start) and auto_start_enabled(env),
                eager=args.eager,
            ),
        )
        return proxy.run()
    except LifecycleError as error:
        print(f"[mcp-launcher] {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

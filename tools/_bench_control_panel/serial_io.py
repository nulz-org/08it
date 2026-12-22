"""Open-send-close serial burst and native press-hold-release transport execution."""

from __future__ import annotations

import contextlib
import os
import sys
import time
from typing import TYPE_CHECKING, Any, Protocol

if sys.platform != "win32":
    import select
    import termios
    import tty

from tools._bench_control_panel.protocol import (
    DEFAULT_BAUD_RATE,
    ROOT_PROMPT,
    BurstResult,
    CommandStep,
    HoldSession,
    SerialBurstError,
    encode_console_line,
    estimate_step_timeout,
)
from tools.serial_transport import PySerialTransport

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


class TtyHandle(Protocol):
    """Minimal byte-stream TTY handle used by burst and hold senders."""

    def write_all(self, data: bytes, timeout_s: float = 1.5, /) -> None: ...
    def read_chunk(self, max_bytes: int, timeout_s: float, /) -> bytes: ...
    def close(self) -> None: ...


class RawTtyHandle:
    """Cross-platform serial handle (pyserial by path, or POSIX fd for PTY tests)."""

    def __init__(
        self,
        fd: int | None = None,
        *,
        owns_fd: bool = True,
        baud_rate: int = DEFAULT_BAUD_RATE,
        serial_transport: PySerialTransport | None = None,
    ) -> None:
        self._fd = fd
        self._owns_fd = owns_fd
        self._serial = serial_transport
        self._closed = False
        self._saved_termios: Any = None
        if (
            sys.platform != "win32"
            and serial_transport is None
            and fd is not None
            and os.isatty(fd)
        ):
            self._saved_termios = termios.tcgetattr(fd)
            tty.setraw(fd, termios.TCSANOW)
            attrs = termios.tcgetattr(fd)
            speed_const = getattr(termios, f"B{baud_rate}", termios.B115200)
            attrs[4] = speed_const
            attrs[5] = speed_const
            attrs[2] |= termios.CLOCAL | termios.CREAD
            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
            termios.tcflush(fd, termios.TCIFLUSH)

    @classmethod
    def open_path(
        cls, port: str, *, baud_rate: int = DEFAULT_BAUD_RATE
    ) -> RawTtyHandle:
        transport = PySerialTransport.open_path(
            port,
            baud_rate=baud_rate,
            write_timeout=1.5,
            flush_input=True,
            error_cls=SerialBurstError,
        )
        return cls(None, owns_fd=False, baud_rate=baud_rate, serial_transport=transport)

    def write_all(self, data: bytes, timeout_s: float = 1.5) -> None:
        if self._closed:
            raise SerialBurstError("TTY handle is closed")
        if self._serial is not None:
            self._serial.write(data)
            return
        if sys.platform == "win32" or self._fd is None:
            raise SerialBurstError("No serial transport available")

        view = memoryview(data)
        sent = 0
        deadline = time.monotonic() + timeout_s
        while sent < len(view):
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise SerialBurstError("timed out waiting for serial write")
            _, writable, _ = select.select([], [self._fd], [], min(rem, 0.2))
            if not writable:
                continue
            written = os.write(self._fd, view[sent:])
            if written <= 0:
                raise SerialBurstError("short write on serial port")
            sent += written

    def read_chunk(self, max_bytes: int, timeout_s: float) -> bytes:
        if self._closed:
            raise SerialBurstError("TTY handle is closed")
        if self._serial is not None:
            return self._serial.read(max_bytes, timeout_s)
        if sys.platform == "win32" or self._fd is None:
            raise SerialBurstError("No serial transport available")

        ready, _, _ = select.select([self._fd], [], [], max(0.0, timeout_s))
        if not ready:
            return b""
        try:
            return os.read(self._fd, max_bytes)
        except BlockingIOError:
            return b""
        except OSError as exc:
            raise SerialBurstError(f"serial read failed: {exc}") from exc

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._serial is not None:
            self._serial.close()
            return
        if (
            sys.platform != "win32"
            and self._saved_termios is not None
            and self._fd is not None
        ):
            with contextlib.suppress(OSError):
                termios.tcflush(self._fd, termios.TCIOFLUSH)
                termios.tcsetattr(self._fd, termios.TCSANOW, self._saved_termios)
        if self._owns_fd and self._fd is not None:
            os.close(self._fd)


def _send_and_read_one(
    handle: TtyHandle,
    line: str,
    *,
    wait_reply: bool,
    timeout_s: float,
) -> bytes:
    wire = encode_console_line(line)
    handle.write_all(wire)
    if not wait_reply:
        time.sleep(0.012)
        return b""
    buf = bytearray()
    deadline = time.monotonic() + timeout_s
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        chunk = handle.read_chunk(1024, min(rem, 0.03))
        if not chunk:
            continue
        buf.extend(chunk)
        if ROOT_PROMPT in buf:
            tail = handle.read_chunk(256, 0.005)
            if tail:
                buf.extend(tail)
            break
    return bytes(buf)


def send_serial_burst(  # noqa: PLR0913
    port: str,
    steps: Sequence[CommandStep],
    *,
    baud_rate: int = DEFAULT_BAUD_RATE,
    wait_reply: bool = True,
    base_timeout_s: float = 0.45,
    label: str = "",
    open_fn: Callable[[str, int], TtyHandle] | None = None,
) -> BurstResult:
    """Open `port`, transmit all `steps`, optionally read up to `xanavi>`, and close."""
    if not port:
        return BurstResult(
            port="",
            commands=tuple(s.line for s in steps),
            response="",
            elapsed_ms=0.0,
            ok=False,
            error="No serial port selected",
            label=label,
        )
    if not steps:
        return BurstResult(
            port=port,
            commands=(),
            response="",
            elapsed_ms=0.0,
            ok=True,
            label=label,
        )

    opener = open_fn or (lambda p, b: RawTtyHandle.open_path(p, baud_rate=b))
    t0 = time.monotonic()
    chunks: list[bytes] = []
    handle: TtyHandle | None = None
    try:
        for step in steps:
            encode_console_line(step.line)
        handle = opener(port, baud_rate)
        for step in steps:
            timeout_s = step.read_timeout_s or estimate_step_timeout(
                step.line, base_timeout_s
            )
            reply = _send_and_read_one(
                handle, step.line, wait_reply=wait_reply, timeout_s=timeout_s
            )
            if reply:
                chunks.append(reply)
            if step.delay_after_s > 0:
                time.sleep(step.delay_after_s)

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        text = (
            b"".join(chunks)
            .decode("ascii", errors="replace")
            .replace("\r\n", "\n")
            .replace("\r", "\n")
        )
        return BurstResult(
            port=port,
            commands=tuple(s.line for s in steps),
            response=text.strip(),
            elapsed_ms=elapsed_ms,
            ok=True,
            label=label,
            pulses=len(steps),
        )
    except (SerialBurstError, OSError, ValueError, RuntimeError) as exc:
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return BurstResult(
            port=port,
            commands=tuple(s.line for s in steps),
            response=b"".join(chunks).decode("ascii", errors="replace").strip(),
            elapsed_ms=elapsed_ms,
            ok=False,
            error=str(exc),
            label=label,
        )
    finally:
        if handle is not None:
            handle.close()


def _run_hold_pulses(
    handle: TtyHandle,
    session: HoldSession,
    *,
    t0: float,
    sent_cmds: list[str],
) -> int:
    pulses = 1
    while not session.stop_event.is_set():
        if (time.monotonic() - t0) >= session.max_duration_s:
            break
        session.wake_event.wait(timeout=session.repeat_interval_s)
        session.wake_event.clear()
        if session.stop_event.is_set():
            break
        cmd = session.press_cmd_fn()
        _send_and_read_one(handle, cmd, wait_reply=session.wait_reply, timeout_s=0.18)
        if not sent_cmds or sent_cmds[-1] != cmd:
            sent_cmds.append(cmd)
        pulses += 1
    return pulses


def execute_hold_session(
    session: HoldSession,
    *,
    open_fn: Callable[[str, int], TtyHandle] | None = None,
) -> BurstResult:
    """Execute one live native press-hold-release gesture and immediately close the port."""
    if not session.port:
        return BurstResult(
            port="",
            commands=(),
            response="",
            elapsed_ms=0.0,
            ok=False,
            error="No serial port selected",
            label=session.label,
        )

    opener = open_fn or (lambda p, b: RawTtyHandle.open_path(p, baud_rate=b))
    t0 = time.monotonic()
    handle: TtyHandle | None = None
    sent_cmds: list[str] = []
    chunks: list[bytes] = []
    pulses = 0
    try:
        first_cmd = session.press_cmd_fn()
        encode_console_line(first_cmd)
        if session.release_cmd is not None and session.release_cmd:
            encode_console_line(session.release_cmd)

        handle = opener(session.port, session.baud_rate)
        reply = _send_and_read_one(
            handle, first_cmd, wait_reply=session.wait_reply, timeout_s=0.25
        )
        sent_cmds.append(first_cmd)
        if reply:
            chunks.append(reply)

        pulses = _run_hold_pulses(handle, session, t0=t0, sent_cmds=sent_cmds)

        if session.release_cmd is not None and session.release_cmd:
            rel_reply = _send_and_read_one(
                handle,
                session.release_cmd,
                wait_reply=session.wait_reply,
                timeout_s=0.25,
            )
            sent_cmds.append(session.release_cmd)
            if rel_reply:
                chunks.append(rel_reply)

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        text = (
            b"".join(chunks)
            .decode("ascii", errors="replace")
            .replace("\r\n", "\n")
            .replace("\r", "\n")
        )
        return BurstResult(
            port=session.port,
            commands=tuple(sent_cmds),
            response=text.strip(),
            elapsed_ms=elapsed_ms,
            ok=True,
            label=session.label,
            pulses=pulses,
        )
    except (SerialBurstError, OSError, ValueError, RuntimeError) as exc:
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return BurstResult(
            port=session.port,
            commands=tuple(sent_cmds),
            response=b"".join(chunks).decode("ascii", errors="replace").strip(),
            elapsed_ms=elapsed_ms,
            ok=False,
            error=str(exc),
            label=session.label,
            pulses=pulses,
        )
    finally:
        if handle is not None:
            handle.close()

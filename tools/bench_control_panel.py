#!/usr/bin/env python3
"""Realistic standalone serial control panel for the Nissan/Infiniti 08IT unit.

Renders a physical JDM V36 Skyline / Infiniti G37 08IT center console stack:
  - Top hooded 800x480 touchscreen flanked by compact bench MFD/Diag shortcuts.
  - Upper Multifunction Switch (IT-Commander) fascia in brushed titanium silver
    with sculpted curved keys, glowing cobalt-blue rotary halo ring, 8-way D-pad
    with diagonal index ticks, center ENTER dome, lower DISC/FM-AM/GUIDE/BACK
    keys, and illuminated red Hazard switch.
  - Lower brushed gunmetal audio/clock/climate fascia with RHD layout
    (left TUNE/FOLDER + PUSH SOUND and right VOL + PUSH ON-OFF blue-lit rotary
    knobs), curved SEEK/TRACK and Traffic/PROG-AUTO.P keys flanking a live
    real-time oval analog clock, recessed round presets 1..6, illuminated CD/DVD
    slot bar, and dual-zone HVAC pod (blue-red LH/RH temperature knobs + 4x2
    climate switch bank).

Serial lifecycle:
  - While idle, NO serial file descriptor is held open (`PORT FREE`).
  - One-shot actions (rotary ticks, `mfd 2`, `PUSHAUDIO`, service commands)
    open the port, transmit, optionally read up to `xanavi>`, and immediately
    close the port.
  - Physical push buttons, D-pad directions, steering switches, and the
    touchscreen implement native press-hold-release:
      * `<ButtonPress-1>` opens the port and sends the initial press packet.
      * While the button stays held, a 95 ms keep-alive pulse feeds `IOM_SW`
        inside its verified 210 ms `RcvIntv` (`0x09f78410 = 21`) window so
        native HMI repeat and long-press (`kind 6`) timers trigger organically.
      * `<ButtonRelease-1>` (or `<FocusOut>` safety guard) sends an immediate
        release (`call 0x083382fc,10,5,<sw_code>` when Fast Release is enabled,
        or stops pulsing for pure-`swm` 210 ms auto-release; touchscreen sends
        `swm 105 81 0 0 48`) and immediately closes the serial port.

Usage:
  uv run python tools/bench_control_panel.py
  uv run python tools/bench_control_panel.py --port /dev/cu.usbmodem80301
  uv run python tools/bench_control_panel.py --port /dev/cu.usbmodem80301 --send "ver"
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import math
import os
from pathlib import Path
import queue
import sys
import threading
import time
from typing import Callable, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.serial_transport import (
    PySerialTransport,
    discover_08it_serial_ports,
)

ROOT_PROMPT = b"xanavi>"
DEFAULT_BAUD_RATE = 115200
MAX_CONSOLE_LINE_BYTES = 80
SCREEN_WIDTH = 800
SCREEN_HEIGHT = 480

# Canonical console canvas geometry (shared with automated layout tests).
CANVAS_WIDTH = 740
CANVAS_HEIGHT = 590
DIAL_CENTER = (370.0, 206.0)
DIAL_OUTER_RADIUS = 74.0
TUNE_KNOB_CENTER = (138.0, 374.0)
VOL_KNOB_CENTER = (602.0, 374.0)
HVAC_LH_KNOB_CENTER = (152.0, 531.0)
HVAC_RH_KNOB_CENTER = (588.0, 531.0)

# Verified APP.BIN IOM_SW push state machine entry (`0x0833c1a0` calls it with
# param_1=1 on press, param_1=10 on release; `RcvIntv` = 21 * 10ms = 210ms).
IOM_SW_PUSH_NOTIFY_VA = 0x083382FC
IOM_SW_PUSH_DEV_TYPE = 5
HOLD_KEEPALIVE_INTERVAL_S = 0.095
MAX_HOLD_DURATION_S = 10.0

# Verified Table[7] (V36 / Skyline / G37, csw=0x5e) active center-switch keys.
# Tuple: (key_no, event_id, label)
TABLE7_KEYS: tuple[tuple[int, int, str], ...] = (
    (0x00, 0x1002, "ENTER"),
    (0x01, 0x1003, "BACK"),
    (0x02, 0x1004, "KEY 0x02"),
    (0x03, 0x1005, "KEY 0x03"),
    (0x04, 0x1007, "PRESET 1"),
    (0x05, 0x1008, "PRESET 2"),
    (0x06, 0x1009, "PRESET 3"),
    (0x07, 0x100A, "PRESET 4"),
    (0x08, 0x100B, "PRESET 5"),
    (0x09, 0x100C, "PRESET 6"),
    (0x0A, 0x100D, "SETTING"),
    (0x0B, 0x100E, "DEST"),
    (0x0C, 0x100F, "MAP"),
    (0x0D, 0x1010, "ROUTE"),
    (0x0E, 0x1011, "ZOOM -"),
    (0x0F, 0x1012, "ZOOM +"),
    (0x10, 0x1014, "DISP D/N"),
    (0x11, 0x101A, "TRACK / SEEK v"),
    (0x12, 0x1019, "SEEK ^"),
    (0x19, 0x101D, "FM-AM"),
    (0x1A, 0x101E, "DISC"),
    (0x21, 0x1025, "TV / AUX"),
    (0x22, 0x1025, "KEY 0x22"),
    (0x23, 0x1027, "PROG / AUTO.P"),
    (0x2B, 0x102E, "TRAFFIC / INFO"),
    (0x31, 0x1020, "SOUND / AUDIO"),
    (0x32, 0x1035, "STATUS"),
    (0x33, 0x1036, "CARWINGS"),
    (0x3F, 0x105C, "FUNCTION"),
    (0x40, 0x1034, "INFO"),
    (0x41, 0x1057, "OPERATOR"),
    (0x42, 0x1033, "GUIDE / VOICE"),
    (0x43, 0x106E, "CAMERA"),
)

# Additional active keys present in fallback Table[11] (csw=0xd0).
TABLE11_EXTRA_KEYS: tuple[tuple[int, int], ...] = (
    (0x13, 0x1065), (0x14, 0x103A), (0x15, 0x105B), (0x16, 0x105E),
    (0x17, 0x1066), (0x18, 0x1031), (0x1B, 0x101F), (0x1C, 0x1020),
    (0x1D, 0x1021), (0x1E, 0x1022), (0x1F, 0x1059), (0x20, 0x1058),
    (0x24, 0x105A), (0x25, 0x106C), (0x26, 0x1028), (0x27, 0x1060),
    (0x28, 0x1042), (0x29, 0x1061), (0x2A, 0x102D), (0x2C, 0x1030),
    (0x2D, 0x102F), (0x2E, 0x1067), (0x2F, 0x1068), (0x30, 0x106A),
    (0x35, 0x103F), (0x36, 0x1040), (0x39, 0x103E), (0x3A, 0x103D),
    (0x3B, 0x1071), (0x3E, 0x1024), (0x44, 0x105D), (0x45, 0x1055),
    (0x46, 0x1056), (0x49, 0x1063), (0x4A, 0x1064), (0x4B, 0x105F),
    (0x4E, 0x106B),
)

# Steering wheel keys (`swm 103 0x100 <key_no> <hold>` -> table 0x09ec80a4).
STEERING_KEYS: tuple[tuple[int, int], ...] = (
    (0x00, 0x1092), (0x01, 0x1093), (0x02, 0x1094), (0x03, 0x1095),
    (0x04, 0x1096), (0x05, 0x1097), (0x06, 0x1098), (0x07, 0x1099),
    (0x08, 0x10B1), (0x09, 0x10B2), (0x0A, 0x10AB), (0x0B, 0x10AC),
    (0x0C, 0x10A9), (0x0D, 0x10AA), (0x0E, 0x109A), (0x0F, 0x109C),
    (0x10, 0x10A8), (0x11, 0x10AD), (0x13, 0x10A7), (0x14, 0x109F),
    (0x15, 0x109E), (0x16, 0x10AE), (0x17, 0x10AF), (0x18, 0x10B0),
)

# Direct MFD / HMI events (`mfd 2 <p2>`).
MFD_DIRECT_EVENTS: tuple[tuple[int, str, str], ...] = (
    (0, "MFD", "0x105c"),
    (1, "START/STOP", "0x10a8"),
    (2, "MARKER", "0x10a6"),
    (3, "SELFCHK", "0x1122"),
    (4, "FUNC CHK", "0x1134"),
    (6, "NISMO", "0x1137"),
)

# Rotary encoders (`swm 107 <dir> <code> <steps>`).
ROTARY_ENCODERS: tuple[tuple[int, str], ...] = (
    (0, "Menu Dial"),
    (1, "Volume"),
    (2, "Tune / Folder"),
    (4, "HVAC Temp"),
    (5, "HVAC Temp LH"),
    (6, "HVAC Temp RH"),
    (7, "HVAC Fan"),
)

# Verified read-only / diagnostic commands for the Service tab.
SERVICE_COMMANDS: tuple[tuple[str, str, str], ...] = (
    ("ver", "ver", "BOT/APP versions"),
    ("verall 0", "verall 0", "All ECU versions"),
    ("switch 2", "switch 2", "Active switch unit_id"),
    ("hmi 3", "hmi 3", "PKB/IGN/REV/ILL/SPD"),
    ("hmi 110 3", "hmi 110 3", "Hard-button log"),
    ("xrcnf", "xrcnf", "Factory config / VT"),
    ("sys 2 4 1", "sys 2 4 1", "Effective VehicleType"),
    ("ms 0", "ms 0", "Heap headroom"),
    ("proms", "proms", "PROM blocks 0..8"),
    ("SW Trace ON", "switch 8 1", "Verbose HMI SW log"),
    ("SW Trace OFF", "switch 8 0", "Mute HMI SW log"),
    ("IOM_SW Log", "swm 2", "Toggle IOM_SW event log"),
    ("Table 11 (0xd0)", "switch 3 0 0xd0", "Enable full key table"),
    ("Table 7 (0x5e)", "switch 3 0 0x5e", "Restore V36 key table"),
    ("Beep Test", "swm 20", "Short buzzer beep"),
)


class SerialBurstError(RuntimeError):
    """Raised when a serial open-send-close transaction fails."""


@dataclass(frozen=True)
class CommandStep:
    """One console command inside a single open/close serial burst."""

    line: str
    delay_after_s: float = 0.0
    read_timeout_s: float | None = None


@dataclass(frozen=True)
class BurstResult:
    """Outcome of a single open -> send -> close serial transaction or hold."""

    port: str
    commands: tuple[str, ...]
    response: str
    elapsed_ms: float
    ok: bool
    error: str | None = None
    label: str = ""
    pulses: int = 1


@dataclass
class HoldSession:
    """Mutable coordination object for one live native press-hold-release gesture."""

    label: str
    port: str
    baud_rate: int
    wait_reply: bool
    press_cmd_fn: Callable[[], str]
    release_cmd: str | None = None
    repeat_interval_s: float = HOLD_KEEPALIVE_INTERVAL_S
    max_duration_s: float = MAX_HOLD_DURATION_S
    stop_event: threading.Event = field(default_factory=threading.Event)
    wake_event: threading.Event = field(default_factory=threading.Event)
    started_at: float = field(default_factory=time.monotonic)

    def notify_update(self) -> None:
        """Wake the hold loop immediately (e.g. touchscreen drag move)."""
        self.wake_event.set()

    def release(self) -> None:
        """Signal the worker to release the button and close the serial port."""
        self.stop_event.set()
        self.wake_event.set()


def sw_code_center(key_no: int) -> int:
    """Return the exact 32-bit IOM_SW switch code for a primary center button."""
    if not (0 <= key_no <= 0x63):
        raise ValueError(f"key_no out of range 0..0x63: {key_no:#x}")
    return 0x01020000 | key_no


def sw_code_dpad(direction: int) -> int:
    """Return the exact 32-bit IOM_SW switch code for an 8-way D-pad direction."""
    if not (0 <= direction <= 7):
        raise ValueError(f"direction out of range 0..7: {direction}")
    return 0x01020200 | direction


def sw_code_steering(key_no: int) -> int:
    """Return the exact 32-bit IOM_SW switch code for a steering wheel button."""
    if not (0 <= key_no <= 0x1F):
        raise ValueError(f"steering key_no out of range 0..0x1f: {key_no:#x}")
    return 0x03010000 | key_no


def cmd_push_release(sw_code: int) -> str:
    """Build exact thread-safe IOM_SW release call (`0x083382fc(10, 5, sw_code)`)."""
    return f"call 0x{IOM_SW_PUSH_NOTIFY_VA:08x},10,{IOM_SW_PUSH_DEV_TYPE},0x{sw_code:08x}"


def cmd_center_push(key_no: int, hold: int = 0) -> str:
    """Build `swm 101 0x200 <key_no> <hold>` for a primary center-switch button."""
    if not (0 <= key_no <= 0x63):
        raise ValueError(f"key_no out of range 0..0x63: {key_no:#x}")
    if not (0 <= hold <= 0x31):
        raise ValueError(f"hold out of range 0..49: {hold}")
    return f"swm 101 0x200 0x{key_no:02x} {hold}"


def cmd_dpad(direction: int, hold: int = 0) -> str:
    """Build `swm 101 0x202 <dir> <hold>` for 8-way joystick / D-pad (0..7)."""
    if not (0 <= direction <= 7):
        raise ValueError(f"direction out of range 0..7: {direction}")
    if not (0 <= hold <= 0x31):
        raise ValueError(f"hold out of range 0..49: {hold}")
    return f"swm 101 0x202 {direction} {hold}"


def cmd_audio_power(hold: int = 0) -> str:
    """Build `swm 101 0x100 0 <hold>` for AV ON/OFF (PUSHAUDIO)."""
    if not (0 <= hold <= 0x31):
        raise ValueError(f"hold out of range 0..49: {hold}")
    return f"swm 101 0x100 0 {hold}"


def cmd_steering_push(key_no: int, hold: int = 0) -> str:
    """Build `swm 103 0x100 <key_no> <hold>` for steering wheel switch."""
    if not (0 <= key_no <= 0x1F):
        raise ValueError(f"steering key_no out of range 0..0x1f: {key_no:#x}")
    if not (0 <= hold <= 0x31):
        raise ValueError(f"hold out of range 0..49: {hold}")
    return f"swm 103 0x100 0x{key_no:02x} {hold}"


def cmd_rotary(encoder_code: int, clockwise: bool, steps: int = 1) -> str:
    """Build `swm 107 <dir> <code> <steps>` for a primary rotary encoder.

    In APP.BIN `0x0833c404`: dir=0 -> +1 (CW/up/right), dir=1 -> -1 (CCW/down/left).
    """
    if not (0 <= encoder_code <= 7):
        raise ValueError(f"encoder_code out of range 0..7: {encoder_code}")
    if not (1 <= steps <= 15):
        raise ValueError(f"steps out of range 1..15: {steps}")
    direction = 0 if clockwise else 1
    return f"swm 107 {direction} {encoder_code} {steps}"


def cmd_touch_press(x: int, y: int) -> str:
    """Build `swm 105 81 <x> <y> 49` for touchscreen press/drag."""
    cx = max(0, min(SCREEN_WIDTH - 1, int(x)))
    cy = max(0, min(SCREEN_HEIGHT - 1, int(y)))
    return f"swm 105 81 {cx} {cy} 49"


def cmd_touch_release() -> str:
    """Build `swm 105 81 0 0 48` for touchscreen release."""
    return "swm 105 81 0 0 48"


def cmd_touch_tap(x: int, y: int, hold_s: float = 0.08) -> list[CommandStep]:
    """Build a press + release `swm 105` touchscreen tap burst at (x, y)."""
    return [
        CommandStep(cmd_touch_press(x, y), delay_after_s=max(0.02, hold_s)),
        CommandStep(cmd_touch_release()),
    ]


def cmd_mfd_event(event_index: int) -> str:
    """Build `mfd 2 <event_index>` for direct MFD / SELFCHK / NISMO events."""
    if event_index < 0:
        raise ValueError(f"event_index must be >= 0: {event_index}")
    return f"mfd 2 {event_index}"


def estimate_step_timeout(line: str, base_timeout_s: float = 0.45) -> float:
    """Compute a safe read timeout accounting for `swm` hold loops."""
    parts = line.strip().split()
    if len(parts) >= 5 and parts[0] == "swm" and parts[1] in {"101", "102", "103", "104"}:
        try:
            hold = int(parts[4], 0)
            if hold > 0:
                return max(base_timeout_s, 0.55 + hold * 0.12)
        except ValueError:
            pass
    if len(parts) >= 2 and parts[0] == "swm" and parts[1] in {"105", "106", "107"}:
        return max(base_timeout_s, 0.55)
    if parts and parts[0] in {"verall", "xrcnf", "proms", "sys"}:
        return max(base_timeout_s, 1.5)
    return base_timeout_s


def encode_console_line(line: str, line_ending: bytes = b"\r") -> bytes:
    """Encode one ASCII command line within the 80-byte SYS_shell buffer limit."""
    stripped = line.strip()
    if not stripped:
        raise SerialBurstError("command must be non-empty")
    if "\r" in stripped or "\n" in stripped:
        raise SerialBurstError("command must not embed CR or LF")
    raw = stripped.encode("ascii")
    if len(raw) + len(line_ending) > MAX_CONSOLE_LINE_BYTES:
        raise SerialBurstError(
            f"command exceeds {MAX_CONSOLE_LINE_BYTES}-byte SYS_shell limit"
        )
    return raw + line_ending


def discover_serial_ports() -> list[str]:
    """Return candidate serial ports across Windows/macOS/Linux, prioritizing 08IT USB CDC."""
    return discover_08it_serial_ports()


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
        self._saved_termios: list[object] | None = None
        if serial_transport is None and fd is not None and os.isatty(fd):
            import termios
            import tty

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
    def open_path(cls, port: str, *, baud_rate: int = DEFAULT_BAUD_RATE) -> "RawTtyHandle":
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
        assert self._fd is not None
        import select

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
        assert self._fd is not None
        import select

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
        if self._saved_termios is not None and self._fd is not None:
            try:
                import termios

                termios.tcflush(self._fd, termios.TCIOFLUSH)
                termios.tcsetattr(self._fd, termios.TCSANOW, self._saved_termios)
            except OSError:
                pass
        if self._owns_fd and self._fd is not None:
            os.close(self._fd)


def _send_and_read_one(
    handle: RawTtyHandle,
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


def send_serial_burst(
    port: str,
    steps: Sequence[CommandStep],
    *,
    baud_rate: int = DEFAULT_BAUD_RATE,
    wait_reply: bool = True,
    base_timeout_s: float = 0.45,
    label: str = "",
    open_fn: Callable[[str, int], RawTtyHandle] | None = None,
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
    handle: RawTtyHandle | None = None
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
    except Exception as exc:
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


def execute_hold_session(
    session: HoldSession,
    *,
    open_fn: Callable[[str, int], RawTtyHandle] | None = None,
) -> BurstResult:
    """Execute one live native press-hold-release gesture and immediately close the port.

    Opens the port once on press, repeats `session.press_cmd_fn()` every
    `session.repeat_interval_s` (95 ms, safely inside the 210 ms `RcvIntv` window)
    while `session.stop_event` is unset, optionally transmits `session.release_cmd`
    immediately on release, and ALWAYS closes the TTY handle in `finally:`.
    """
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
    handle: RawTtyHandle | None = None
    sent_cmds: list[str] = []
    chunks: list[bytes] = []
    pulses = 0
    try:
        first_cmd = session.press_cmd_fn()
        encode_console_line(first_cmd)
        if session.release_cmd:
            encode_console_line(session.release_cmd)

        handle = opener(session.port, session.baud_rate)

        reply = _send_and_read_one(
            handle, first_cmd, wait_reply=session.wait_reply, timeout_s=0.25
        )
        sent_cmds.append(first_cmd)
        pulses = 1
        if reply:
            chunks.append(reply)

        while not session.stop_event.is_set():
            if (time.monotonic() - t0) >= session.max_duration_s:
                break
            session.wake_event.wait(timeout=session.repeat_interval_s)
            session.wake_event.clear()
            if session.stop_event.is_set():
                break
            cmd = session.press_cmd_fn()
            _send_and_read_one(
                handle, cmd, wait_reply=session.wait_reply, timeout_s=0.18
            )
            if not sent_cmds or sent_cmds[-1] != cmd:
                sent_cmds.append(cmd)
            pulses += 1

        if session.release_cmd:
            rel_reply = _send_and_read_one(
                handle, session.release_cmd, wait_reply=session.wait_reply, timeout_s=0.25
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
    except Exception as exc:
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


# --- Realistic V36 Skyline 08IT Automotive Palette ---
PAL_BG = "#0c0e12"
PAL_HOOD = "#14171d"
PAL_HOOD_RIM = "#2b313c"

# Upper MFS brushed titanium-silver housing
PAL_SILVER_BASE = "#8a8f96"
PAL_SILVER_LIGHT = "#b5bbc3"
PAL_SILVER_MID = "#767b82"
PAL_SILVER_DARK = "#52575e"
PAL_SILVER_CAVITY = "#0b0d10"

# Lower brushed gunmetal aluminum faceplate
PAL_GUNMETAL_BASE = "#4d4e50"
PAL_GUNMETAL_TOP = "#636568"
PAL_GUNMETAL_DARK = "#393a3c"
PAL_GUNMETAL_RIM = "#7c7e82"

# Satin matte-black OEM keycaps
PAL_OEM_KEY = "#181a1f"
PAL_OEM_KEY_HOVER = "#252932"
PAL_OEM_KEY_PRESS = "#302414"
PAL_OEM_KEY_EDGE = "#343944"
PAL_OEM_KEY_PRESS_EDGE = "#f59e0b"

# Illuminated legends & LED accents
PAL_LEGEND_WHITE = "#f1f5f9"
PAL_LEGEND_DIM = "#94a3b8"
PAL_LEGEND_AMBER = "#fbbf24"
PAL_LEGEND_CYAN = "#38bdf8"
PAL_LEGEND_GTR = "#f87171"

# Cobalt-blue V36 night backlight halos
PAL_BLUE_BLOOM = "#1e3a8a"
PAL_BLUE_MID = "#3b6bff"
PAL_BLUE_CORE = "#93b8ff"
PAL_BLUE_OFF_OUTER = "#1c2230"
PAL_BLUE_OFF_CORE = "#2d3748"

# Ice-blue CD slot LEDs
PAL_CD_LED_ON = "#cfe4ff"
PAL_CD_LED_GLOW = "#60a5fa"
PAL_CD_LED_OFF = "#27303d"

# Hazard red
PAL_HAZARD_ON = "#ff3333"
PAL_HAZARD_FLASH = "#ff8080"
PAL_HAZARD_OFF = "#991b1b"


def _rounded_rect_points(x1: float, y1: float, x2: float, y2: float, r: float, steps: int = 4) -> list[float]:
    """Build a crisp rounded rectangle polygon without slow Tk Bezier `smooth=True`."""
    r = max(0.0, min(r, (x2 - x1) / 2.0, (y2 - y1) / 2.0))
    if r <= 0.5:
        return [x1, y1, x2, y1, x2, y2, x1, y2]
    corners = (
        (x2 - r, y1 + r, -90.0, 0.0),
        (x2 - r, y2 - r, 0.0, 90.0),
        (x1 + r, y2 - r, 90.0, 180.0),
        (x1 + r, y1 + r, 180.0, 270.0),
    )
    pts: list[float] = []
    for cx, cy, a0, a1 in corners:
        for i in range(steps + 1):
            ang = math.radians(a0 + (a1 - a0) * (i / steps))
            pts.extend((cx + r * math.cos(ang), cy + r * math.sin(ang)))
    return pts


def _poly_centroid(pts: Sequence[float]) -> tuple[float, float]:
    xs = pts[0::2]
    ys = pts[1::2]
    return sum(xs) / len(xs), sum(ys) / len(ys)


def _circle_arc_points(
    cx: float, cy: float, r: float, y_start: float, y_end: float, side: str, steps: int = 8
) -> list[float]:
    """Sample points along left ('left') or right ('right') edge of a circle."""
    pts: list[float] = []
    for i in range(steps + 1):
        t = i / steps
        y = y_start + (y_end - y_start) * t
        dy = y - cy
        dx = math.sqrt(max(0.0, r * r - dy * dy))
        x = cx - dx if side == "left" else cx + dx
        pts.extend((x, y))
    return pts


def _ellipse_arc_points(
    cx: float, cy: float, rx: float, ry: float, y_start: float, y_end: float, side: str, steps: int = 8
) -> list[float]:
    """Sample points along left ('left') or right ('right') edge of an ellipse."""
    pts: list[float] = []
    for i in range(steps + 1):
        t = i / steps
        y = y_start + (y_end - y_start) * t
        ny = max(-1.0, min(1.0, (y - cy) / ry))
        dx = rx * math.sqrt(max(0.0, 1.0 - ny * ny))
        x = cx - dx if side == "left" else cx + dx
        pts.extend((x, y))
    return pts


def _mfs_outer_housing_polygon() -> list[float]:
    """Build the sculpted brushed-silver outer housing silhouette of the V36 MFS panel."""
    dcx, dcy = DIAL_CENTER
    r_arch = 86.0
    pts: list[float] = [
        104.0, 127.0,
        292.0, 127.0,
    ]
    # Smooth circular crest over the dial bezel
    for i in range(15):
        ang = math.radians(152.0 - i * (124.0 / 14.0))
        pts.extend((dcx + r_arch * math.cos(ang), dcy - r_arch * math.sin(ang)))
    pts.extend([
        448.0, 127.0,
        636.0, 127.0,
        646.0, 130.0,
        652.0, 138.0,
        660.0, 256.0,
        657.0, 266.0,
        652.0, 272.0,
        652.0, 302.0,
        646.0, 310.0,
        638.0, 312.0,
        514.0, 312.0,
        508.0, 309.0,
        442.0, 309.0,
    ])
    # Lower arc cradling the circular dial between BACK and GUIDE
    for i in range(11):
        ang = math.radians(-38.0 - i * (104.0 / 10.0))
        pts.extend((dcx + 87.0 * math.cos(ang), dcy - 87.0 * math.sin(ang)))
    pts.extend([
        298.0, 309.0,
        232.0, 309.0,
        226.0, 312.0,
        102.0, 312.0,
        94.0, 310.0,
        88.0, 302.0,
        88.0, 272.0,
        83.0, 266.0,
        80.0, 256.0,
        88.0, 138.0,
        94.0, 130.0,
    ])
    return pts


def _audio_wave_polygon() -> list[float]:
    """Build the curved black upper audio wing housing sweeping around knobs & oval clock."""
    pts: list[float] = []
    # Left knob outer left curve
    lx, ly, lr = TUNE_KNOB_CENTER[0], TUNE_KNOB_CENTER[1], 36.0
    for i in range(13):
        ang = math.radians(118.0 + i * (124.0 / 12.0))
        pts.extend((lx + lr * math.cos(ang), ly + lr * math.sin(ang)))
    # Smooth cosine arch across top from left knob over oval clock to right knob
    for i in range(25):
        t = i / 24.0
        x = 152.0 + (588.0 - 152.0) * t
        bell = math.exp(-((x - 370.0) / 86.0) ** 2)
        y = 339.0 - 13.0 * bell
        pts.extend((x, y))
    # Right knob outer right curve
    rx, ry = VOL_KNOB_CENTER[0], VOL_KNOB_CENTER[1]
    for i in range(13):
        ang = math.radians(-62.0 + i * (124.0 / 12.0))
        pts.extend((rx + lr * math.cos(ang), ry + lr * math.sin(ang)))
    # Smooth cosine dip across bottom under oval clock back to left knob
    for i in range(25):
        t = i / 24.0
        x = 588.0 - (588.0 - 152.0) * t
        bell = math.exp(-((x - 370.0) / 86.0) ** 2)
        y = 409.0 + 13.0 * bell
        pts.extend((x, y))
    return pts


def _watch_hand_polygon(
    cx: float, cy: float, angle_rad: float, length_x: float, length_y: float,
    tail: float, half_w: float
) -> list[float]:
    """Build a sleek tapered baton watch hand polygon on an elliptical clock face."""
    ca, sa = math.cos(angle_rad), math.sin(angle_rad)
    px, py = -sa, ca
    tip_x, tip_y = cx + length_x * ca, cy + length_y * sa
    base_x, base_y = cx - tail * ca, cy - tail * sa
    mid_x, mid_y = cx + (length_x * 0.25) * ca, cy + (length_y * 0.25) * sa
    return [
        tip_x, tip_y,
        mid_x + half_w * px, mid_y + half_w * py,
        base_x + (half_w * 0.65) * px, base_y + (half_w * 0.65) * py,
        base_x - (half_w * 0.65) * px, base_y - (half_w * 0.65) * py,
        mid_x - half_w * px, mid_y - half_w * py,
    ]


def launch_gui(initial_port: str | None = None, initial_baud: int = DEFAULT_BAUD_RATE) -> int:
    """Launch the realistic standalone Tkinter 08IT center-console panel."""
    import tkinter as tk
    from tkinter import messagebox, ttk

    root = tk.Tk()
    root.title("08IT V36 Skyline Console Panel")
    root.geometry("824x846")
    root.minsize(820, 816)

    ui_font = "Helvetica Neue" if sys.platform == "darwin" else "Helvetica"
    mono_font = "Menlo" if sys.platform == "darwin" else "Courier"

    # Serial worker thread: runs both one-shot bursts and live native holds sequentially
    work_q: queue.Queue[object] = queue.Queue()
    result_q: queue.Queue[BurstResult] = queue.Queue()
    busy_flag = threading.Event()
    active_hold_lock = threading.Lock()
    active_hold: list[HoldSession | None] = [None]

    def worker_loop() -> None:
        while True:
            item = work_q.get()
            if item is None:
                return
            busy_flag.set()
            try:
                if isinstance(item, HoldSession):
                    res = execute_hold_session(item)
                else:
                    port, baud, wait_reply, label, steps = item  # type: ignore[misc]
                    res = send_serial_burst(
                        port,
                        steps,
                        baud_rate=baud,
                        wait_reply=wait_reply,
                        label=label,
                    )
            finally:
                busy_flag.clear()
            result_q.put(res)

    worker = threading.Thread(target=worker_loop, daemon=True)
    worker.start()

    # Tk state
    port_var = tk.StringVar()
    baud_var = tk.StringVar(value=str(initial_baud))
    wait_reply_var = tk.BooleanVar(value=True)
    fast_release_var = tk.BooleanVar(value=True)
    backlight_var = tk.BooleanVar(value=True)
    custom_cmd_var = tk.StringVar()
    cmd_history: list[str] = []
    history_idx = [-1]

    # Visual state trackers (all 5 physical rotary encoders: 0=Dial, 1=Vol, 2=Tune, 5=TempLH, 6=TempRH)
    dial_angles: dict[int, float] = {0: 0.0, 1: 0.0, 2: 0.0, 5: 0.0, 6: 0.0}
    last_wheel_ts: dict[int, float] = {0: 0.0, 1: 0.0, 2: 0.0, 5: 0.0, 6: 0.0}
    touch_pos = [400, 240]
    touch_active = [False]
    hazard_blinking = [False]
    hazard_phase = [False]
    hvac_led_state = {"recirc": True, "ac": True, "clean": False, "auto": True}

    def get_port_and_baud() -> tuple[str, int]:
        port = port_var.get().strip()
        try:
            baud = int(baud_var.get())
        except ValueError:
            baud = DEFAULT_BAUD_RATE
        return port, baud

    def refresh_ports() -> None:
        ports = discover_serial_ports()
        port_combo["values"] = ports
        cur = port_var.get().strip()
        if initial_port and not cur:
            port_var.set(initial_port)
        elif cur and cur in ports:
            pass
        elif ports:
            port_var.set(ports[0])

    def set_status(text: str, color: str) -> None:
        status_lbl.configure(text=text, fg=color)

    def append_log(text: str) -> None:
        log_text.configure(state="normal")
        log_text.insert("end", text + "\n")
        log_text.see("end")
        log_text.configure(state="disabled")

    def enqueue_burst(steps: list[CommandStep], label: str = "") -> None:
        port, baud = get_port_and_baud()
        if not port:
            set_status("NO PORT", "#dc2626")
            append_log("[ERR] Select or enter a serial port first")
            return
        set_status(f"TX {label}".strip(), "#d97706")
        work_q.put((port, baud, wait_reply_var.get(), label, steps))

    def send_line(line: str, label: str = "") -> None:
        enqueue_burst([CommandStep(line)], label=label or line)

    def start_native_hold(
        label: str,
        press_cmd_fn: Callable[[], str],
        release_cmd: str | None,
    ) -> HoldSession | None:
        port, baud = get_port_and_baud()
        if not port:
            set_status("NO PORT", "#dc2626")
            append_log("[ERR] Select or enter a serial port first")
            return None
        with active_hold_lock:
            if active_hold[0] is not None:
                active_hold[0].release()
            sess = HoldSession(
                label=label,
                port=port,
                baud_rate=baud,
                wait_reply=wait_reply_var.get(),
                press_cmd_fn=press_cmd_fn,
                release_cmd=release_cmd,
            )
            active_hold[0] = sess
        set_status(f"HOLD {label} 0.0s", "#f59e0b")
        work_q.put(sess)
        return sess

    def end_native_hold(sess: HoldSession | None = None) -> None:
        with active_hold_lock:
            cur = active_hold[0]
            if cur is None:
                return
            if sess is not None and cur is not sess:
                return
            cur.release()
            active_hold[0] = None

    def start_center_hold(key_no: int, label: str) -> HoldSession | None:
        cmd = cmd_center_push(key_no, 0)
        rel = cmd_push_release(sw_code_center(key_no)) if fast_release_var.get() else None
        return start_native_hold(label, lambda: cmd, rel)

    def start_dpad_hold(direction: int, label: str) -> HoldSession | None:
        cmd = cmd_dpad(direction, 0)
        rel = cmd_push_release(sw_code_dpad(direction)) if fast_release_var.get() else None
        return start_native_hold(label, lambda: cmd, rel)

    def start_steering_hold(key_no: int, label: str) -> HoldSession | None:
        cmd = cmd_steering_push(key_no, 0)
        rel = cmd_push_release(sw_code_steering(key_no)) if fast_release_var.get() else None
        return start_native_hold(label, lambda: cmd, rel)

    def send_rotary_tick(code: int, cw: bool, steps: int = 1, label: str = "") -> None:
        if code in dial_angles:
            dial_angles[code] = (dial_angles[code] + (18.0 if cw else -18.0) * steps) % 360.0
            update_knob_indicator(code)
        # Drop stale queued rotary bursts if the queue is backed up so UI & serial stay crisp
        if work_q.qsize() >= 6:
            return
        send_line(cmd_rotary(code, cw, steps), label=label or f"ENC{code} {'+' if cw else '-'}{steps}")

    def poll_results() -> None:
        with active_hold_lock:
            cur_hold = active_hold[0]
        if cur_hold is not None:
            held_s = time.monotonic() - cur_hold.started_at
            prefix = "LONG HOLD" if held_s >= 0.8 else "HOLD"
            color = "#ef4444" if held_s >= 1.5 else "#f59e0b"
            set_status(f"{prefix} {cur_hold.label} {held_s:.1f}s", color)

        try:
            while True:
                res = result_q.get_nowait()
                cmd_str = " ; ".join(res.commands)
                tag = f"[{res.label}] " if res.label else ""
                pulse_info = f", {res.pulses}x" if res.pulses > 1 else ""
                if res.ok:
                    with active_hold_lock:
                        still_holding = active_hold[0] is not None
                    if not still_holding and not busy_flag.is_set() and work_q.empty():
                        set_status(f"PORT FREE ({res.elapsed_ms:.0f} ms)", "#16a34a")
                    append_log(f"> {tag}{cmd_str}  ({res.elapsed_ms:.0f} ms{pulse_info})")
                    if res.response:
                        lines = [
                            ln
                            for ln in res.response.splitlines()
                            if ln.strip()
                            and ln.strip() != "xanavi>"
                            and ln.strip() not in res.commands
                            and not ln.strip().startswith("EmulateSwEvent")
                        ]
                        for ln in lines[:16]:
                            append_log(f"  {ln}")
                        if len(lines) > 16:
                            append_log(f"  ... ({len(lines) - 16} more lines)")
                else:
                    set_status("ERROR (PORT FREE)", "#dc2626")
                    append_log(f"! {tag}{cmd_str} -> {res.error}")
        except queue.Empty:
            pass
        delay_ms = 40 if (cur_hold is not None or busy_flag.is_set()) else 90
        root.after(delay_ms, poll_results)

    # --- Top connection & options bar ---
    top = ttk.Frame(root, padding=(8, 6, 8, 2))
    top.pack(fill="x")

    ttk.Label(top, text="Port:").pack(side="left")
    port_combo = ttk.Combobox(top, textvariable=port_var, width=23)
    port_combo.pack(side="left", padx=(4, 4))
    ttk.Button(top, text="Refresh", width=7, command=refresh_ports).pack(side="left", padx=(0, 8))

    ttk.Label(top, text="Baud:").pack(side="left")
    ttk.Combobox(
        top, textvariable=baud_var, values=("115200", "9600", "38400"), width=7, state="readonly"
    ).pack(side="left", padx=(4, 8))

    status_lbl = tk.Label(top, text="PORT FREE", fg="#16a34a", font=(ui_font, 11, "bold"))
    status_lbl.pack(side="right", padx=(4, 2))

    opts = ttk.Frame(root, padding=(8, 0, 8, 3))
    opts.pack(fill="x")

    ttk.Checkbutton(opts, text="Wait xanavi>", variable=wait_reply_var).pack(side="left", padx=(0, 10))
    ttk.Checkbutton(
        opts, text="Instant release (IOM_SW)", variable=fast_release_var
    ).pack(side="left", padx=(0, 12))

    blue_halo_items: list[tuple[int, str, str]] = []  # (item_id, on_color, off_color)
    cd_led_items: list[tuple[int, str, str]] = []  # (item_id, on_color, off_color)

    def apply_backlight() -> None:
        lit = backlight_var.get()
        for item_id, on_col, off_col in blue_halo_items:
            canvas.itemconfigure(item_id, outline=on_col if lit else off_col)
        for item_id, on_col, off_col in cd_led_items:
            canvas.itemconfigure(item_id, fill=on_col if lit else off_col)
        if not hazard_blinking[0]:
            h_col = PAL_HAZARD_ON if lit else PAL_HAZARD_OFF
            for tid in hazard_tri_ids:
                canvas.itemconfigure(tid, outline=h_col)

    ttk.Checkbutton(
        opts, text="Night Backlight", variable=backlight_var, command=apply_backlight
    ).pack(side="left")

    # --- Main tabs ---
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=8, pady=(0, 3))

    tab_console = ttk.Frame(nb, padding=2)
    tab_all = ttk.Frame(nb, padding=6)
    tab_service = ttk.Frame(nb, padding=8)
    nb.add(tab_console, text="08IT V36 Panel")
    nb.add(tab_all, text="All Keys")
    nb.add(tab_service, text="Service")

    # ================= TAB 1: REALISTIC V36 SKYLINE 08IT CONSOLE =================
    canvas = tk.Canvas(
        tab_console,
        width=CANVAS_WIDTH,
        height=CANVAS_HEIGHT,
        bg=PAL_BG,
        highlightthickness=0,
    )
    canvas.pack(anchor="center", pady=(2, 0))
    # Full dark canvas backdrop (ensures crisp dark contrast in both live Tk and vector exports)
    canvas.create_rectangle(0, 0, CANVAS_WIDTH, CANVAS_HEIGHT, fill=PAL_BG, outline="")

    # Hover telemetry readout bar as a separate tk.Label (NEVER mutates Canvas text/bbox
    # inside <Enter>/<Leave>, preventing Tk 9.0 PickCurrentItem idle-loop re-picks).
    DEFAULT_HINT = (
        "Hover any button or knob for code details  |  Hold buttons for native long press  |  Scroll wheel on dials"
    )
    hint_lbl = tk.Label(
        tab_console,
        text=DEFAULT_HINT,
        bg="#12151c",
        fg="#94a3b8",
        font=(mono_font, 9),
        anchor="center",
        pady=2,
    )
    hint_lbl.pack(fill="x", padx=12, pady=(1, 2))
    last_hint = [DEFAULT_HINT, "#94a3b8"]

    def set_hint(text: str, color: str = "#cbd5e1") -> None:
        if last_hint[0] == text and last_hint[1] == color:
            return
        last_hint[0] = text
        last_hint[1] = color
        hint_lbl.configure(text=text, fg=color)

    def clear_hint() -> None:
        set_hint(DEFAULT_HINT, "#94a3b8")

    # Active visual press tracker
    active_visual_reset: list[Callable[[], None] | None] = [None]

    def reset_active_visual() -> None:
        fn = active_visual_reset[0]
        if fn is not None:
            active_visual_reset[0] = None
            fn()

    # Reusable OEM sculpted polygon button builder (invariant outline width prevents
    # Tk 9.0 DisplayCanvas -> PickCurrentItem <Enter>/<Leave> boundary oscillation).
    def make_oem_poly_button(
        points: list[float],
        *,
        tag: str,
        label: str = "",
        hint: str,
        smooth: bool = False,
        font_size: int = 10,
        text_pos: tuple[float, float] | None = None,
        text_offset: tuple[float, float] = (0.0, 0.0),
        accent: str = PAL_LEGEND_WHITE,
        fill_norm: str = PAL_OEM_KEY,
        outline_norm: str = PAL_OEM_KEY_EDGE,
        on_press: Callable[[], HoldSession | None] | None = None,
        on_click: Callable[[], None] | None = None,
        extra_draw: Callable[[float, float, str], list[int]] | None = None,
    ) -> tuple[int, int | None]:
        del smooth
        shadow_pts = [v + (1.2 if i % 2 == 0 else 1.8) for i, v in enumerate(points)]
        canvas.create_polygon(shadow_pts, fill="#050608", outline="")
        body = canvas.create_polygon(
            points, fill=fill_norm, outline=outline_norm, width=1.4, tags=tag,
        )
        if text_pos is not None:
            cx, cy = text_pos
        else:
            cx, cy = _poly_centroid(points)
        tx = cx + text_offset[0]
        ty = cy + text_offset[1]

        txt_id: int | None = None
        if label:
            txt_id = canvas.create_text(
                tx, ty,
                text=label,
                fill=accent,
                font=(ui_font, font_size, "bold"),
                justify="center",
                tags=tag,
            )

        extra_ids = extra_draw(cx, cy, tag) if extra_draw is not None else []
        sess_box: list[HoldSession | None] = [None]
        hovered = [False]

        def visual_normal() -> None:
            hovered[0] = False
            canvas.itemconfigure(body, fill=fill_norm, outline=outline_norm)
            if txt_id is not None:
                canvas.itemconfigure(txt_id, fill=accent)

        def visual_hover() -> None:
            set_hint(hint)
            if sess_box[0] is None and not hovered[0]:
                hovered[0] = True
                canvas.itemconfigure(body, fill=PAL_OEM_KEY_HOVER, outline="#64748b")

        def visual_pressed() -> None:
            hovered[0] = False
            canvas.itemconfigure(body, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE)
            if txt_id is not None:
                canvas.itemconfigure(txt_id, fill=PAL_LEGEND_AMBER)

        def _press(_e: tk.Event) -> None:
            reset_active_visual()
            visual_pressed()
            set_hint(f"ACTIVE: {hint}", PAL_LEGEND_AMBER)
            if on_press is not None:
                sess_box[0] = on_press()
                active_visual_reset[0] = visual_normal
            elif on_click is not None:
                on_click()

        def _release(_e: tk.Event) -> None:
            if sess_box[0] is not None:
                end_native_hold(sess_box[0])
                sess_box[0] = None
            visual_normal()
            if active_visual_reset[0] == visual_normal:
                active_visual_reset[0] = None

        canvas.tag_bind(tag, "<Enter>", lambda _e: visual_hover())
        canvas.tag_bind(
            tag, "<Leave>",
            lambda _e: (clear_hint(), visual_normal()) if sess_box[0] is None else None,
        )
        canvas.tag_bind(tag, "<ButtonPress-1>", _press)
        canvas.tag_bind(tag, "<ButtonRelease-1>", _release)
        for eid in extra_ids:
            canvas.addtag_withtag(tag, eid)
        return body, txt_id

    # ================= ZONE A: HOODED 800x480 TOUCHSCREEN + BENCH RAIL =================
    canvas.create_polygon(
        _rounded_rect_points(12, 6, 728, 112, 10),
        fill=PAL_HOOD, outline=PAL_HOOD_RIM, width=1.4,
    )
    canvas.create_text(
        22, 17, text="BENCH MFD (mfd 2 / 0x3f)", anchor="w",
        fill="#64748b", font=(ui_font, 8, "bold"),
    )
    canvas.create_text(
        718, 17, text="BENCH DIAG / DISPLAY", anchor="e",
        fill="#64748b", font=(ui_font, 8, "bold"),
    )

    # Recessed 800x480 Touchscreen (160x96 = exact 5:3 ratio, centered at x=290..450, y=11..107)
    tp_x0, tp_y0, tp_w, tp_h = 290, 11, 160, 96
    canvas.create_polygon(
        _rounded_rect_points(tp_x0 - 5, tp_y0 - 3, tp_x0 + tp_w + 5, tp_y0 + tp_h + 3, 6),
        fill="#06080b", outline="#3c4350", width=1.4,
    )
    tp_bg = canvas.create_rectangle(
        tp_x0, tp_y0, tp_x0 + tp_w, tp_y0 + tp_h,
        fill="#0b1220", outline="#1e293b", width=1, tags="touchpad",
    )
    canvas.create_line(
        tp_x0 + tp_w / 2, tp_y0, tp_x0 + tp_w / 2, tp_y0 + tp_h,
        fill="#172338", dash=(2, 3), tags="touchpad",
    )
    canvas.create_line(
        tp_x0, tp_y0 + tp_h / 2, tp_x0 + tp_w, tp_y0 + tp_h / 2,
        fill="#172338", dash=(2, 3), tags="touchpad",
    )
    # Subtle glass specular reflection line
    canvas.create_line(
        tp_x0 + 6, tp_y0 + 3, tp_x0 + 46, tp_y0 + 3,
        fill="#1e2d45", width=1, tags="touchpad",
    )
    tp_label_id = canvas.create_text(
        tp_x0 + tp_w / 2, tp_y0 + 11,
        text="800x480 TOUCH", fill="#64748b", font=(mono_font, 8), tags="touchpad",
    )
    tp_ripple = canvas.create_oval(
        -20, -20, -20, -20, outline=PAL_LEGEND_CYAN, width=1.8, tags="touchpad"
    )
    tp_dot = canvas.create_oval(
        -20, -20, -20, -20, fill=PAL_LEGEND_AMBER, outline="", tags="touchpad"
    )

    touch_hold_ref: list[HoldSession | None] = [None]

    def _tp_coords(event: tk.Event) -> tuple[int, int, float, float]:
        lx = max(0.0, min(float(tp_w - 1), event.x - tp_x0))
        ly = max(0.0, min(float(tp_h - 1), event.y - tp_y0))
        sx = max(0, min(SCREEN_WIDTH - 1, int(round(lx * SCREEN_WIDTH / tp_w))))
        sy = max(0, min(SCREEN_HEIGHT - 1, int(round(ly * SCREEN_HEIGHT / tp_h))))
        return sx, sy, tp_x0 + lx, tp_y0 + ly

    def on_tp_press(event: tk.Event) -> None:
        sx, sy, px, py = _tp_coords(event)
        touch_pos[0], touch_pos[1] = sx, sy
        touch_active[0] = True
        canvas.itemconfigure(tp_bg, fill="#11223b")
        canvas.coords(tp_ripple, px - 8, py - 8, px + 8, py + 8)
        canvas.coords(tp_dot, px - 2.5, py - 2.5, px + 2.5, py + 2.5)
        canvas.itemconfigure(tp_label_id, text=f"PRESS ({sx},{sy})", fill=PAL_LEGEND_AMBER)
        set_hint(f"Touchscreen PRESS ({sx}, {sy})  |  swm 105 81 {sx} {sy} 49", PAL_LEGEND_AMBER)
        touch_hold_ref[0] = start_native_hold(
            f"TP({sx},{sy})",
            lambda: cmd_touch_press(touch_pos[0], touch_pos[1]),
            cmd_touch_release(),
        )

    def on_tp_drag(event: tk.Event) -> None:
        if not touch_active[0]:
            return
        sx, sy, px, py = _tp_coords(event)
        if abs(sx - touch_pos[0]) >= 4 or abs(sy - touch_pos[1]) >= 4:
            touch_pos[0], touch_pos[1] = sx, sy
            canvas.coords(tp_ripple, px - 8, py - 8, px + 8, py + 8)
            canvas.coords(tp_dot, px - 2.5, py - 2.5, px + 2.5, py + 2.5)
            canvas.itemconfigure(tp_label_id, text=f"DRAG ({sx},{sy})", fill=PAL_LEGEND_AMBER)
            set_hint(f"Touchscreen DRAG ({sx}, {sy})  |  swm 105 81 {sx} {sy} 49", PAL_LEGEND_AMBER)
            if touch_hold_ref[0] is not None:
                touch_hold_ref[0].notify_update()

    def on_tp_release(_event: tk.Event) -> None:
        if not touch_active[0]:
            return
        touch_active[0] = False
        canvas.itemconfigure(tp_bg, fill="#0b1220")
        canvas.coords(tp_ripple, -20, -20, -20, -20)
        canvas.coords(tp_dot, -20, -20, -20, -20)
        canvas.itemconfigure(tp_label_id, text="800x480 TOUCH", fill="#64748b")
        end_native_hold(touch_hold_ref[0])
        touch_hold_ref[0] = None

    def on_tp_hover(event: tk.Event) -> None:
        if touch_active[0]:
            return
        sx, sy, _, _ = _tp_coords(event)
        canvas.itemconfigure(tp_label_id, text=f"X={sx:3d} Y={sy:3d}", fill="#94a3b8")
        set_hint(f"800x480 Resistive Touch ({sx}, {sy})  |  Click, hold, or drag (swm 105)")

    canvas.tag_bind("touchpad", "<ButtonPress-1>", on_tp_press)
    canvas.tag_bind("touchpad", "<B1-Motion>", on_tp_drag)
    canvas.tag_bind("touchpad", "<ButtonRelease-1>", on_tp_release)
    canvas.tag_bind("touchpad", "<Motion>", on_tp_hover)
    canvas.tag_bind("touchpad", "<Leave>", lambda _e: clear_hint() if not touch_active[0] else None)

    # Compact 2x2 bench MFD buttons on left & 2x2 diag/disp buttons on right
    bench_left = [
        (0, 0, "MFD", PAL_LEGEND_GTR, "mfd_ev_0", "Direct MFD (0x105c)  |  mfd 2 0",
         None, lambda: send_line(cmd_mfd_event(0), label="MFD")),
        (1, 0, "FUNC 0x3F", PAL_LEGEND_GTR, "mfs_k_3f", "R35 FUNCTION (key 0x3f -> 0x105c)  |  swm 101 0x200 0x3f 0",
         lambda: start_center_hold(0x3F, "FUNCTION"), None),
        (0, 1, "START/STOP", PAL_LEGEND_CYAN, "mfd_ev_1", "Lap Timer START/STOP (0x10a8)  |  mfd 2 1",
         None, lambda: send_line(cmd_mfd_event(1), label="START/STOP")),
        (1, 1, "MARKER", PAL_LEGEND_CYAN, "mfd_ev_2", "Lap Marker (0x10a6)  |  mfd 2 2",
         None, lambda: send_line(cmd_mfd_event(2), label="MARKER")),
    ]
    for col, row, lbl, acc, tag, hint, press_fn, click_fn in bench_left:
        bx1 = 22 + col * 128
        by1 = 28 + row * 40
        make_oem_poly_button(
            _rounded_rect_points(bx1, by1, bx1 + 120, by1 + 33, 6),
            tag=tag, label=lbl, hint=hint, smooth=True,
            font_size=9, accent=acc,
            fill_norm="#1a1f28", outline_norm="#333c4c",
            on_press=press_fn, on_click=click_fn,
        )

    bench_right = [
        (0, 0, "SELFCHK", PAL_LEGEND_AMBER, "mfd_ev_3", "Self-Diagnosis Screen (0x1122)  |  mfd 2 3",
         None, lambda: send_line(cmd_mfd_event(3), label="SELFCHK")),
        (1, 0, "FUNC CHK", PAL_LEGEND_CYAN, "mfd_ev_4", "Function Check (0x1134)  |  mfd 2 4",
         None, lambda: send_line(cmd_mfd_event(4), label="FUNC CHK")),
        (0, 1, "NISMO", PAL_LEGEND_GTR, "mfd_ev_6", "NISMO Mode on Gear Page (0x1137)  |  mfd 2 6",
         None, lambda: send_line(cmd_mfd_event(6), label="NISMO")),
        (1, 1, "DISP D/N", PAL_LEGEND_AMBER, "mfs_disp_10", "Display Day/Night (key 0x10 -> 0x1014)  |  swm 101 0x200 0x10 0",
         lambda: start_center_hold(0x10, "DISP"), None),
    ]
    for col, row, lbl, acc, tag, hint, press_fn, click_fn in bench_right:
        bx1 = 468 + col * 128
        by1 = 28 + row * 40
        make_oem_poly_button(
            _rounded_rect_points(bx1, by1, bx1 + 120, by1 + 33, 6),
            tag=tag, label=lbl, hint=hint, smooth=True,
            font_size=9, accent=acc,
            fill_norm="#1a1f28", outline_norm="#333c4c",
            on_press=press_fn, on_click=click_fn,
        )

    # ================= ZONE B: V36 MULTIFUNCTION SWITCH (IT-COMMANDER) =================
    dcx, dcy = DIAL_CENTER
    housing_pts = _mfs_outer_housing_polygon()
    canvas.create_polygon(
        [v + (2 if i % 2 == 0 else 4) for i, v in enumerate(housing_pts)],
        smooth=False, fill="#040507", outline="",
    )
    canvas.create_polygon(
        housing_pts, smooth=False, fill=PAL_SILVER_BASE, outline=PAL_SILVER_LIGHT, width=1.8,
    )
    canvas.create_line(108, 130, 290, 130, fill="#cfd5dd", width=1.2)
    canvas.create_line(450, 130, 632, 130, fill="#cfd5dd", width=1.2)
    canvas.create_line(102, 309, 224, 309, fill=PAL_SILVER_DARK, width=1.5)
    canvas.create_line(516, 309, 638, 309, fill=PAL_SILVER_DARK, width=1.5)

    # Recessed dark key wells on left and right wings (giving authentic tight OEM seams)
    left_well = [
        98, 134, 323, 134,
        *_circle_arc_points(dcx, dcy, 85.0, 134.0, 263.0, "left", 10),
        88, 263,
    ]
    canvas.create_polygon(left_well, fill=PAL_SILVER_CAVITY, outline="#5b6068", width=1.2)
    right_well = [
        642, 134, 417, 134,
        *_circle_arc_points(dcx, dcy, 85.0, 134.0, 263.0, "right", 10),
        652, 263,
    ]
    canvas.create_polygon(right_well, fill=PAL_SILVER_CAVITY, outline="#5b6068", width=1.2)

    # Sculpted Left 3x2 Key Bank (gentle OEM side angle + circular dial arc)
    def _left_outer_x(y: float) -> float:
        return 100.0 - 10.0 * ((y - 136.0) / 125.0)

    def _left_mid_x(y: float) -> float:
        return 168.0 - 10.0 * ((y - 136.0) / 125.0)

    mfs_rows = [(136.0, 175.0), (179.0, 218.0), (222.0, 261.0)]

    def draw_headset_icon(cx: float, cy: float, tag: str) -> list[int]:
        ids: list[int] = []
        iy = cy - 6.5
        ids.append(
            canvas.create_arc(
                cx - 6.5, iy - 5.5, cx + 6.5, iy + 7.5,
                start=0, extent=180, style="arc", outline=PAL_LEGEND_WHITE, width=1.7, tags=tag,
            )
        )
        ids.append(canvas.create_oval(cx - 8.0, iy - 0.5, cx - 4.2, iy + 4.8, fill=PAL_LEGEND_WHITE, outline="", tags=tag))
        ids.append(canvas.create_oval(cx + 4.2, iy - 0.5, cx + 8.0, iy + 4.8, fill=PAL_LEGEND_WHITE, outline="", tags=tag))
        ids.append(canvas.create_line(cx + 5.5, iy + 3.8, cx + 1.5, iy + 6.5, fill=PAL_LEGEND_WHITE, width=1.3, tags=tag))
        return ids

    def draw_camera_box(cx: float, cy: float, tag: str) -> list[int]:
        return [
            canvas.create_polygon(
                _rounded_rect_points(cx - 25, cy - 10.5, cx + 25, cy + 10.5, 4),
                fill="", outline="#cbd5e1", width=1.1, tags=tag,
            )
        ]

    # Left outer column: OPER (0x41), STATUS (0x32), TV/AUX (0x21)
    left_outer_specs = [
        (0, 0x41, "OPER", "OPERATOR (key 0x41 -> 0x1057)  |  swm 101 0x200 0x41 0", 8, (0.0, 9.5), draw_headset_icon),
        (1, 0x32, "STATUS", "STATUS (key 0x32 -> 0x1035)  |  swm 101 0x200 0x32 0", 9, (0.0, 0.0), None),
        (2, 0x21, "TV\nAUX", "TV / AUX (key 0x21 -> 0x1025)  |  swm 101 0x200 0x21 0", 9, (0.0, 0.0), None),
    ]
    for row, key_no, lbl, hint, fs, toff, extra in left_outer_specs:
        y1, y2 = mfs_rows[row]
        cy_mid = (y1 + y2) / 2.0
        cx_mid = (_left_outer_x(cy_mid) + _left_mid_x(cy_mid) - 1.8) / 2.0
        pts = [
            _left_outer_x(y1), y1,
            _left_mid_x(y1) - 1.8, y1,
            _left_mid_x(y2) - 1.8, y2,
            _left_outer_x(y2), y2,
        ]
        make_oem_poly_button(
            pts, tag=f"mfs_k_{key_no:02x}", label=lbl, hint=hint,
            font_size=fs, text_pos=(cx_mid, cy_mid), text_offset=toff,
            on_press=lambda k=key_no, l=lbl.replace("\n", "/"): start_center_hold(k, l),
            extra_draw=extra,
        )

    # Left inner curved column: CARWINGS (0x33), INFO (0x40), SETTING (0x0a)
    left_inner_specs = [
        (0, 0x33, "CARWINGS", "CARWINGS / MFD remap (key 0x33 -> 0x1036 / 0x105c)  |  swm 101 0x200 0x33 0", 11),
        (1, 0x40, "INFO", "INFO (key 0x40 -> 0x1034)  |  swm 101 0x200 0x40 0", 11),
        (2, 0x0A, "SETTING", "SETTING (key 0x0a -> 0x100d)  |  swm 101 0x200 0x0a 0", 11),
    ]
    for row, key_no, lbl, hint, fs in left_inner_specs:
        y1, y2 = mfs_rows[row]
        cy_mid = (y1 + y2) / 2.0
        x_l = _left_mid_x(cy_mid) + 1.8
        x_r = dcx - math.sqrt(max(0.0, 87.0 * 87.0 - (cy_mid - dcy) ** 2))
        arc = _circle_arc_points(dcx, dcy, 87.0, y1, y2, "left", 8)
        pts = [
            _left_mid_x(y1) + 1.8, y1,
            *arc,
            _left_mid_x(y2) + 1.8, y2,
        ]
        make_oem_poly_button(
            pts, tag=f"mfs_k_{key_no:02x}", label=lbl, hint=hint,
            font_size=fs, text_pos=((x_l + x_r) / 2.0, cy_mid),
            on_press=lambda k=key_no, l=lbl: start_center_hold(k, l),
        )

    # Right inner curved column: DEST (0x0b), ROUTE (0x0d), MAP (0x0c)
    right_inner_specs = [
        (0, 0x0B, "DEST", "DEST (key 0x0b -> 0x100e)  |  swm 101 0x200 0x0b 0", 11),
        (1, 0x0D, "ROUTE", "ROUTE (key 0x0d -> 0x1010)  |  swm 101 0x200 0x0d 0", 11),
        (2, 0x0C, "MAP", "MAP / Current Pos (key 0x0c -> 0x100f)  |  swm 101 0x200 0x0c 0", 11),
    ]
    for row, key_no, lbl, hint, fs in right_inner_specs:
        y1, y2 = mfs_rows[row]
        cy_mid = (y1 + y2) / 2.0
        x_r = CANVAS_WIDTH - _left_mid_x(cy_mid) - 1.8
        x_l = dcx + math.sqrt(max(0.0, 87.0 * 87.0 - (cy_mid - dcy) ** 2))
        arc = _circle_arc_points(dcx, dcy, 87.0, y2, y1, "right", 8)
        pts = [
            CANVAS_WIDTH - _left_mid_x(y1) - 1.8, y1,
            CANVAS_WIDTH - _left_mid_x(y2) - 1.8, y2,
            *arc,
        ]
        make_oem_poly_button(
            pts, tag=f"mfs_k_{key_no:02x}", label=lbl, hint=hint,
            font_size=fs, text_pos=((x_l + x_r) / 2.0, cy_mid),
            on_press=lambda k=key_no, l=lbl: start_center_hold(k, l),
        )

    # Right outer column: [CAMERA] (0x43), ZOOM - (0x0e), ZOOM + (0x0f)
    right_outer_specs = [
        (0, 0x43, "CAMERA", "CAMERA (key 0x43 -> 0x106e)  |  swm 101 0x200 0x43 0", 8, draw_camera_box),
        (1, 0x0E, "ZOOM -", "ZOOM OUT / WIDE (key 0x0e -> 0x1011)  |  swm 101 0x200 0x0e 0", 9, None),
        (2, 0x0F, "ZOOM +", "ZOOM IN / DETAIL (key 0x0f -> 0x1012)  |  swm 101 0x200 0x0f 0", 9, None),
    ]
    for row, key_no, lbl, hint, fs, extra in right_outer_specs:
        y1, y2 = mfs_rows[row]
        cy_mid = (y1 + y2) / 2.0
        cx_mid = (CANVAS_WIDTH - _left_mid_x(cy_mid) + 1.8 + CANVAS_WIDTH - _left_outer_x(cy_mid)) / 2.0
        pts = [
            CANVAS_WIDTH - _left_mid_x(y1) + 1.8, y1,
            CANVAS_WIDTH - _left_outer_x(y1), y1,
            CANVAS_WIDTH - _left_outer_x(y2), y2,
            CANVAS_WIDTH - _left_mid_x(y2) + 1.8, y2,
        ]
        make_oem_poly_button(
            pts, tag=f"mfs_k_{key_no:02x}", label=lbl, hint=hint,
            font_size=fs, text_pos=(cx_mid, cy_mid),
            on_press=lambda k=key_no, l=lbl: start_center_hold(k, l),
            extra_draw=extra,
        )

    # Bottom row of MFS Panel: DISC (0x1a), FM-AM (0x19), GUIDE (0x42), BACK (0x01), Hazard
    make_oem_poly_button(
        _rounded_rect_points(96, 270, 156, 305, 6),
        tag="mfs_k_1a", label="DISC",
        hint="DISC (key 0x1a -> 0x101e)  |  swm 101 0x200 0x1a 0",
        smooth=True, font_size=10,
        on_press=lambda: start_center_hold(0x1A, "DISC"),
    )
    make_oem_poly_button(
        _rounded_rect_points(159, 270, 223, 305, 6),
        tag="mfs_k_19", label="FM·AM",
        hint="FM-AM (key 0x19 -> 0x101d)  |  swm 101 0x200 0x19 0",
        smooth=True, font_size=10,
        on_press=lambda: start_center_hold(0x19, "FM-AM"),
    )
    make_oem_poly_button(
        _rounded_rect_points(236, 271, 294, 304, 10),
        tag="mfs_k_42", label="GUIDE",
        hint="VOICE / GUIDE (key 0x42 -> 0x1033)  |  swm 101 0x200 0x42 0",
        smooth=True, font_size=9,
        on_press=lambda: start_center_hold(0x42, "GUIDE"),
    )
    make_oem_poly_button(
        _rounded_rect_points(446, 271, 504, 304, 10),
        tag="mfs_back_01", label="BACK",
        hint="BACK (key 0x01 -> 0x1003)  |  swm 101 0x200 0x01 0",
        smooth=True, font_size=9,
        on_press=lambda: start_center_hold(0x01, "BACK"),
    )

    # Illuminated Hazard switch (far-right bottom, authentic double red triangle)
    hazard_tri_ids: list[int] = []

    def draw_hazard_triangles(cx: float, cy: float, tag: str) -> list[int]:
        outer = canvas.create_polygon(
            cx, cy - 10, cx + 11.5, cy + 8.5, cx - 11.5, cy + 8.5,
            fill="", outline=PAL_HAZARD_ON, width=2.2, joinstyle="round", tags=tag,
        )
        inner = canvas.create_polygon(
            cx, cy - 4.5, cx + 5.5, cy + 5.2, cx - 5.5, cy + 5.2,
            fill="", outline=PAL_HAZARD_ON, width=1.4, joinstyle="round", tags=tag,
        )
        hazard_tri_ids.extend((outer, inner))
        return [outer, inner]

    def toggle_hazard() -> None:
        hazard_blinking[0] = not hazard_blinking[0]
        state = "ON" if hazard_blinking[0] else "OFF"
        append_log(f"[BCM] Hazard flasher visual {state} (hardwired to BCM, not 08IT swm)")
        if hazard_blinking[0]:
            tick_hazard_blink()
        else:
            col = PAL_HAZARD_ON if backlight_var.get() else PAL_HAZARD_OFF
            for tid in hazard_tri_ids:
                canvas.itemconfigure(tid, outline=col)

    make_oem_poly_button(
        _rounded_rect_points(517, 270, 644, 305, 7),
        tag="mfs_hazard", label="",
        hint="HAZARD Flasher  |  Hardwired to vehicle BCM (click to toggle visual indicator)",
        smooth=True, on_click=toggle_hazard, extra_draw=draw_hazard_triangles,
    )

    # --- Central Circular Menu Dial + Glowing Cobalt-Blue Halo + 8-Way D-Pad + 決定 ---
    r_bezel = 82.0
    r_dial_out = DIAL_OUTER_RADIUS  # 74.0
    r_chrome = 65.5
    r_dpad_out = 57.0
    r_enter = 21.5

    # Circular brushed silver raised boss
    canvas.create_oval(
        dcx - r_bezel, dcy - r_bezel, dcx + r_bezel, dcy + r_bezel,
        fill="#7f858d", outline="#c2c8d0", width=1.8,
    )
    canvas.create_oval(
        dcx - r_bezel + 3, dcy - r_bezel + 3, dcx + r_bezel - 3, dcy + r_bezel - 3,
        fill="#161920", outline="#4a505a", width=1.4,
    )
    # Multi-layer cobalt-blue LED halo ring matching the OEM panel illumination
    h_bloom = canvas.create_oval(
        dcx - 73.0, dcy - 73.0, dcx + 73.0, dcy + 73.0,
        fill="", outline=PAL_BLUE_BLOOM, width=7.5, tags="menu_dial_ring",
    )
    h_mid = canvas.create_oval(
        dcx - 72.5, dcy - 72.5, dcx + 72.5, dcy + 72.5,
        fill="", outline=PAL_BLUE_MID, width=4.2, tags="menu_dial_ring",
    )
    h_core = canvas.create_oval(
        dcx - 72.5, dcy - 72.5, dcx + 72.5, dcy + 72.5,
        fill="", outline=PAL_BLUE_CORE, width=1.6, tags="menu_dial_ring",
    )
    blue_halo_items.extend([
        (h_bloom, PAL_BLUE_BLOOM, PAL_BLUE_OFF_OUTER),
        (h_mid, PAL_BLUE_MID, PAL_BLUE_OFF_OUTER),
        (h_core, PAL_BLUE_CORE, PAL_BLUE_OFF_CORE),
    ])

    # Polished chrome inner ring + rotating dark rotary dial surface
    canvas.create_oval(
        dcx - r_chrome - 1.5, dcy - r_chrome - 1.5, dcx + r_chrome + 1.5, dcy + r_chrome + 1.5,
        fill="#1e222a", outline="#d1d8e0", width=2.2, tags="menu_dial_ring",
    )
    canvas.create_oval(
        dcx - r_chrome + 1.5, dcy - r_chrome + 1.5, dcx + r_chrome - 1.5, dcy + r_chrome - 1.5,
        fill="#1a1d23", outline="#475569", width=1.0, tags="menu_dial_ring",
    )

    def on_menu_dial_click(event: tk.Event) -> None:
        cw = event.x >= dcx
        send_rotary_tick(0, cw, 1, f"DIAL {'+1' if cw else '-1'}")

    canvas.tag_bind("menu_dial_ring", "<ButtonPress-1>", on_menu_dial_click)
    canvas.tag_bind(
        "menu_dial_ring", "<Enter>",
        lambda _e: set_hint("Menu Rotary Dial (enc 0)  |  Scroll wheel or click L/R ring  |  swm 107 <dir> 0 1"),
    )
    canvas.tag_bind("menu_dial_ring", "<Leave>", lambda _e: clear_hint())

    # 8-way D-Pad wedges (0=UP, 1=UR, 2=RIGHT, 3=DR, 4=DOWN, 5=DL, 6=LEFT, 7=UL)
    # Cardinal paddles carry crisp white triangles; diagonals carry authentic radial white index dashes!
    dpad_specs = [
        (0, "UP", 65, 50),
        (1, "UR", 25, 40),
        (2, "RIGHT", -25, 50),
        (3, "DR", -65, 40),
        (4, "DOWN", -115, 50),
        (5, "DL", -155, 40),
        (6, "LEFT", 155, 50),
        (7, "UL", 115, 40),
    ]
    for d_code, d_lbl, start_deg, ext_deg in dpad_specs:
        tag = f"dpad_{d_code}"
        is_cardinal = (d_code % 2 == 0)
        fill_norm = "#1a1d23" if is_cardinal else "#15171c"
        wedge = canvas.create_arc(
            dcx - r_dpad_out, dcy - r_dpad_out,
            dcx + r_dpad_out, dcy + r_dpad_out,
            start=start_deg, extent=ext_deg,
            style="pieslice", fill=fill_norm, outline="#0a0c0f", width=2.2, tags=tag,
        )
        mid_rad = math.radians(start_deg + ext_deg / 2.0)
        if is_cardinal:
            # Crisp filled white directional triangle matching OEM D-pad markings
            r_tip = 48.0
            r_base = 39.5
            perp = mid_rad + math.pi / 2.0
            half_w = 4.6
            tx = dcx + r_tip * math.cos(mid_rad)
            ty = dcy - r_tip * math.sin(mid_rad)
            bx = dcx + r_base * math.cos(mid_rad)
            by = dcy - r_base * math.sin(mid_rad)
            icon_id = canvas.create_polygon(
                tx, ty,
                bx + half_w * math.cos(perp), by - half_w * math.sin(perp),
                bx - half_w * math.cos(perp), by + half_w * math.sin(perp),
                fill=PAL_LEGEND_WHITE, outline="", tags=tag,
            )
        else:
            # Authentic radial white diagonal index tick mark
            r1, r2 = 38.0, 44.5
            icon_id = canvas.create_line(
                dcx + r1 * math.cos(mid_rad), dcy - r1 * math.sin(mid_rad),
                dcx + r2 * math.cos(mid_rad), dcy - r2 * math.sin(mid_rad),
                fill="#e2e8f0", width=2.2, capstyle="round", tags=tag,
            )

        sess_box: list[HoldSession | None] = [None]

        def _bind_dpad(
            w_id: int = wedge,
            ic_id: int = icon_id,
            fnorm: str = fill_norm,
            card: bool = is_cardinal,
            dc: int = d_code,
            dl: str = d_lbl,
            sb: list[HoldSession | None] = sess_box,
        ) -> None:
            d_hint = f"8-Way D-Pad {dl} (dir {dc})  |  swm 101 0x202 {dc} 0"
            hov_flag = [False]

            def norm() -> None:
                hov_flag[0] = False
                canvas.itemconfigure(w_id, fill=fnorm, outline="#0a0c0f")
                canvas.itemconfigure(ic_id, fill=PAL_LEGEND_WHITE if card else "#e2e8f0")

            def hov() -> None:
                set_hint(d_hint)
                if sb[0] is None and not hov_flag[0]:
                    hov_flag[0] = True
                    canvas.itemconfigure(w_id, fill=PAL_OEM_KEY_HOVER, outline="#475569")

            def prs(_e: tk.Event) -> None:
                reset_active_visual()
                hov_flag[0] = False
                canvas.itemconfigure(w_id, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE)
                canvas.itemconfigure(ic_id, fill=PAL_LEGEND_AMBER)
                set_hint(f"ACTIVE: {d_hint}", PAL_LEGEND_AMBER)
                sb[0] = start_dpad_hold(dc, f"DPAD {dl}")
                active_visual_reset[0] = norm

            def rel(_e: tk.Event) -> None:
                if sb[0] is not None:
                    end_native_hold(sb[0])
                    sb[0] = None
                norm()
                if active_visual_reset[0] == norm:
                    active_visual_reset[0] = None

            canvas.tag_bind(f"dpad_{dc}", "<Enter>", lambda _e: hov())
            canvas.tag_bind(f"dpad_{dc}", "<Leave>", lambda _e: (clear_hint(), norm()) if sb[0] is None else None)
            canvas.tag_bind(f"dpad_{dc}", "<ButtonPress-1>", prs)
            canvas.tag_bind(f"dpad_{dc}", "<ButtonRelease-1>", rel)

        _bind_dpad()

    # Center round ENTER dome button
    enter_tag = "mfs_enter_00"
    canvas.create_oval(
        dcx - r_enter - 2, dcy - r_enter - 2, dcx + r_enter + 2, dcy + r_enter + 2,
        fill="#08090c", outline="",
    )
    enter_oval = canvas.create_oval(
        dcx - r_enter, dcy - r_enter, dcx + r_enter, dcy + r_enter,
        fill="#1e222a", outline="#475060", width=1.8, tags=enter_tag,
    )
    canvas.create_arc(
        dcx - r_enter + 3, dcy - r_enter + 3, dcx + r_enter - 3, dcy + r_enter - 3,
        start=30, extent=120, style="arc", outline="#3c4352", width=1.2, tags=enter_tag,
    )
    enter_txt = canvas.create_text(
        dcx, dcy, text="ENTER", fill=PAL_LEGEND_WHITE,
        font=(ui_font, 8, "bold"), tags=enter_tag,
    )
    enter_sess: list[HoldSession | None] = [None]
    enter_hov = [False]

    def enter_norm() -> None:
        enter_hov[0] = False
        canvas.itemconfigure(enter_oval, fill="#1e222a", outline="#475060")
        canvas.itemconfigure(enter_txt, fill=PAL_LEGEND_WHITE)

    def enter_press(_e: tk.Event) -> None:
        reset_active_visual()
        enter_hov[0] = False
        canvas.itemconfigure(enter_oval, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE)
        canvas.itemconfigure(enter_txt, fill=PAL_LEGEND_AMBER)
        set_hint("ACTIVE: ENTER (key 0x00 -> 0x1002)  |  swm 101 0x200 0x00 0", PAL_LEGEND_AMBER)
        enter_sess[0] = start_center_hold(0x00, "ENTER")
        active_visual_reset[0] = enter_norm

    def enter_release(_e: tk.Event) -> None:
        if enter_sess[0] is not None:
            end_native_hold(enter_sess[0])
            enter_sess[0] = None
        enter_norm()
        if active_visual_reset[0] == enter_norm:
            active_visual_reset[0] = None

    def enter_on_enter(_e: tk.Event) -> None:
        set_hint("ENTER (key 0x00 -> 0x1002)  |  swm 101 0x200 0x00 0")
        if enter_sess[0] is None and not enter_hov[0]:
            enter_hov[0] = True
            canvas.itemconfigure(enter_oval, fill=PAL_OEM_KEY_HOVER)

    canvas.tag_bind(enter_tag, "<Enter>", enter_on_enter)
    canvas.tag_bind(enter_tag, "<Leave>", lambda _e: (clear_hint(), enter_norm()) if enter_sess[0] is None else None)
    canvas.tag_bind(enter_tag, "<ButtonPress-1>", enter_press)
    canvas.tag_bind(enter_tag, "<ButtonRelease-1>", enter_release)

    # ================= ZONE C: V36 BRUSHED GUNMETAL AUDIO / CLOCK / HVAC FASCIA =================
    fx1, fy1, fx2, fy2 = 72.0, 321.0, 668.0, 584.0
    canvas.create_polygon(
        _rounded_rect_points(fx1 + 2, fy1 + 3, fx2 + 2, fy2 + 4, 8),
        fill="#050608", outline="",
    )
    canvas.create_polygon(
        _rounded_rect_points(fx1, fy1, fx2, fy2, 8),
        fill=PAL_GUNMETAL_BASE, outline=PAL_GUNMETAL_RIM, width=1.6,
    )
    # Smooth horizontal brushed anodized gunmetal aluminum sheen (no coarse vertical bars)
    sheen_bands = (
        (3, 18, "#606266"),
        (18, 38, "#585a5d"),
        (38, 68, "#525356"),
        (68, 110, "#4d4e51"),
        (110, 155, "#48494c"),
        (155, 200, "#434447"),
        (200, 236, "#3e3f42"),
        (236, 260, "#393a3d"),
    )
    for dy1, dy2, scol in sheen_bands:
        canvas.create_rectangle(fx1 + 4, fy1 + dy1, fx2 - 4, fy1 + dy2, fill=scol, outline="")
    # Crisp metallic top catchlight & subtle inner side chamfers
    canvas.create_line(fx1 + 10, fy1 + 1.5, fx2 - 10, fy1 + 1.5, fill="#96999f", width=1.3)
    canvas.create_line(fx1 + 10, fy2 - 1.5, fx2 - 10, fy2 - 1.5, fill="#2b2c2f", width=1.2)

    # --- C1: Sweeping Black Audio Wave Housing + Oval Analog Clock ---
    wave_pts = _audio_wave_polygon()
    canvas.create_polygon(
        [v + (0 if i % 2 == 0 else 2.2) for i, v in enumerate(wave_pts)],
        fill="#222326", outline="",
    )
    canvas.create_polygon(
        wave_pts, fill="#14161a", outline="#686b72", width=1.4,
    )

    # Collar labels beside TUNE (left) and VOL (right), matching RHD V36 layout
    canvas.create_text(194, 353, text="TUNE", fill=PAL_LEGEND_WHITE, font=(ui_font, 8, "bold"))
    canvas.create_text(194, 363, text="FOLDER", fill="#cbd5e1", font=(ui_font, 6, "bold"))
    canvas.create_text(194, 389, text="PUSH", fill="#cbd5e1", font=(ui_font, 7, "bold"))
    canvas.create_text(194, 399, text="SOUND", fill=PAL_LEGEND_WHITE, font=(ui_font, 8, "bold"))

    canvas.create_text(546, 354, text="VOL", fill=PAL_LEGEND_WHITE, font=(ui_font, 10, "bold"))
    canvas.create_text(546, 389, text="PUSH", fill="#cbd5e1", font=(ui_font, 7, "bold"))
    canvas.create_text(546, 399, text="ON·OFF", fill=PAL_LEGEND_WHITE, font=(ui_font, 8, "bold"))

    # Left Stacked Curved Buttons: ^ SEEK (0x12) and TRACK v (0x11) with exact visual centering
    clk_cx, clk_cy = 370.0, 374.0

    def _clock_edge_x(y: float, side: str) -> float:
        ny = max(-1.0, min(1.0, (y - clk_cy) / 45.0))
        dx = 88.0 * math.sqrt(max(0.0, 1.0 - ny * ny))
        return clk_cx - dx if side == "left" else clk_cx + dx

    def draw_chevron_up(cx: float, cy: float, tag: str) -> list[int]:
        return [
            canvas.create_line(
                cx - 5.5, cy - 3.5, cx, cy - 9.0, cx + 5.5, cy - 3.5,
                fill=PAL_LEGEND_WHITE, width=1.6, capstyle="round", joinstyle="round", tags=tag,
            )
        ]

    def draw_chevron_down(cx: float, cy: float, tag: str) -> list[int]:
        return [
            canvas.create_line(
                cx - 5.5, cy + 3.5, cx, cy + 9.0, cx + 5.5, cy + 3.5,
                fill=PAL_LEGEND_WHITE, width=1.6, capstyle="round", joinstyle="round", tags=tag,
            )
        ]

    seek_cy = 357.0
    seek_cx = (220.0 + _clock_edge_x(seek_cy, "left")) / 2.0
    seek_pts = [
        220.0, 342.0,
        *_ellipse_arc_points(clk_cx, clk_cy, 88.0, 45.0, 342.0, 372.0, "left", 6),
        220.0, 372.0,
    ]
    make_oem_poly_button(
        seek_pts, tag="aud_12", label="SEEK",
        hint="SEEK UP / >> (key 0x12 -> 0x1019)  |  swm 101 0x200 0x12 0",
        font_size=8, text_pos=(seek_cx, seek_cy), text_offset=(0.0, 5.0),
        on_press=lambda: start_center_hold(0x12, "SEEK ^"),
        extra_draw=draw_chevron_up,
    )

    track_cy = 391.0
    track_cx = (220.0 + _clock_edge_x(track_cy, "left")) / 2.0
    track_pts = [
        220.0, 376.0,
        *_ellipse_arc_points(clk_cx, clk_cy, 88.0, 45.0, 376.0, 406.0, "left", 6),
        220.0, 406.0,
    ]
    make_oem_poly_button(
        track_pts, tag="aud_11", label="TRACK",
        hint="TRACK DOWN / << (key 0x11 -> 0x101a)  |  swm 101 0x200 0x11 0",
        font_size=8, text_pos=(track_cx, track_cy), text_offset=(0.0, -5.0),
        on_press=lambda: start_center_hold(0x11, "TRACK v"),
        extra_draw=draw_chevron_down,
    )

    # Right Stacked Curved Buttons: •))) Traffic/Info (0x2b) and PROG AUTO.P (0x23)
    def draw_wave_icon(cx: float, cy: float, tag: str) -> list[int]:
        ids: list[int] = []
        ox = cx - 7.5
        ids.append(canvas.create_oval(ox - 2.3, cy - 2.3, ox + 2.3, cy + 2.3, fill=PAL_LEGEND_WHITE, outline="", tags=tag))
        for r in (5.8, 9.6, 13.4):
            ids.append(
                canvas.create_arc(
                    ox - r, cy - r, ox + r, cy + r,
                    start=-38, extent=76, style="arc", outline=PAL_LEGEND_WHITE, width=1.6, tags=tag,
                )
            )
        return ids

    traffic_cx = (_clock_edge_x(seek_cy, "right") + 520.0) / 2.0
    traffic_pts = [
        520.0, 342.0,
        520.0, 372.0,
        *_ellipse_arc_points(clk_cx, clk_cy, 88.0, 45.0, 372.0, 342.0, "right", 6),
    ]
    make_oem_poly_button(
        traffic_pts, tag="aud_2b", label="",
        hint="TRAFFIC / AUDIO INFO (key 0x2b -> 0x102e)  |  swm 101 0x200 0x2b 0",
        text_pos=(traffic_cx, seek_cy),
        on_press=lambda: start_center_hold(0x2B, "TRAFFIC"),
        extra_draw=draw_wave_icon,
    )

    prog_cx = (_clock_edge_x(track_cy, "right") + 520.0) / 2.0
    prog_pts = [
        520.0, 376.0,
        520.0, 406.0,
        *_ellipse_arc_points(clk_cx, clk_cy, 88.0, 45.0, 406.0, 376.0, "right", 6),
    ]
    make_oem_poly_button(
        prog_pts, tag="aud_23", label="PROG\nAUTO.P",
        hint="PROG / AUTO.P (key 0x23 -> 0x1027)  |  swm 101 0x200 0x23 0",
        font_size=8, text_pos=(prog_cx, track_cy),
        on_press=lambda: start_center_hold(0x23, "AUTO.P"),
    )

    # Signature V36 / Infiniti Oval Analog Clock (live tapered metallic hands!)
    rx_c, ry_c = 82.0, 40.0
    canvas.create_oval(
        clk_cx - rx_c - 3, clk_cy - ry_c - 3, clk_cx + rx_c + 3, clk_cy + ry_c + 3,
        fill="#0d0e11", outline="#32363e", width=1.2,
    )
    canvas.create_oval(
        clk_cx - rx_c, clk_cy - ry_c, clk_cx + rx_c, clk_cy + ry_c,
        fill="#9aa0aa", outline="#e5e7eb", width=1.8,
    )
    canvas.create_oval(
        clk_cx - rx_c + 4, clk_cy - ry_c + 3.5, clk_cx + rx_c - 4, clk_cy + ry_c - 3.5,
        fill="#222428", outline="#4a4f59", width=1.5,
    )
    canvas.create_oval(
        clk_cx - rx_c + 18, clk_cy - ry_c + 12, clk_cx + rx_c - 18, clk_cy + ry_c - 12,
        fill="#2a2c31", outline="#3e424a", width=1.0,
    )
    for h in range(12):
        ang = math.radians(h * 30.0 - 90.0)
        ca, sa = math.cos(ang), math.sin(ang)
        if h == 0:
            for dx in (-2.0, 2.0):
                canvas.create_line(
                    clk_cx + dx, clk_cy - ry_c + 5.5, clk_cx + dx, clk_cy - ry_c + 12.5,
                    fill="#d1d5db", width=1.4,
                )
        else:
            r_in = 0.72 if h in (3, 6, 9) else 0.78
            r_out = 0.91
            canvas.create_line(
                clk_cx + (rx_c - 5) * r_in * ca, clk_cy + (ry_c - 4) * r_in * sa,
                clk_cx + (rx_c - 5) * r_out * ca, clk_cy + (ry_c - 4) * r_out * sa,
                fill="#cbd5e1", width=1.7 if h in (3, 6, 9) else 1.2,
            )
    canvas.create_arc(
        clk_cx - rx_c + 9, clk_cy - ry_c + 6, clk_cx + rx_c - 9, clk_cy + ry_c - 6,
        start=115, extent=55, style="arc", outline="#606774", width=1.2,
    )
    clk_hour_hand = canvas.create_polygon(
        _watch_hand_polygon(clk_cx, clk_cy, math.radians(-150), 32.0, 19.0, 6.0, 2.4),
        fill="#d8dde6", outline="#111827", width=0.8,
    )
    clk_min_hand = canvas.create_polygon(
        _watch_hand_polygon(clk_cx, clk_cy, math.radians(120), 47.0, 27.0, 7.5, 1.8),
        fill="#f1f5f9", outline="#111827", width=0.8,
    )
    canvas.create_oval(
        clk_cx - 3.6, clk_cy - 3.6, clk_cx + 3.6, clk_cy + 3.6,
        fill="#dce1e9", outline="#475569", width=1.0,
    )

    last_clock_bucket = [-1]

    def update_analog_clock() -> None:
        now = time.localtime()
        bucket = now.tm_hour * 360 + now.tm_min * 6 + (now.tm_sec // 10)
        if bucket != last_clock_bucket[0]:
            last_clock_bucket[0] = bucket
            m_frac = now.tm_min + now.tm_sec / 60.0
            h_frac = (now.tm_hour % 12) + m_frac / 60.0
            h_ang = math.radians(h_frac * 30.0 - 90.0)
            m_ang = math.radians(m_frac * 6.0 - 90.0)
            canvas.coords(
                clk_hour_hand,
                *_watch_hand_polygon(clk_cx, clk_cy, h_ang, 32.0, 19.0, 6.0, 2.4),
            )
            canvas.coords(
                clk_min_hand,
                *_watch_hand_polygon(clk_cx, clk_cy, m_ang, 47.0, 27.0, 7.5, 1.8),
            )
        root.after(2000, update_analog_clock)

    # --- Reusable Blue-Lit Audio Rotary Knob Builder (TUNE/FOLDER on Left, VOL on Right) ---
    knob_indicator_ids: dict[int, list[int]] = {0: [], 1: [], 2: [], 5: [], 6: []}

    def build_blue_lit_knob(
        cx: float,
        cy: float,
        enc_code: int,
        knob_name: str,
        push_hint: str,
        *,
        on_push_press: Callable[[], HoldSession | None] | None = None,
        on_push_click: Callable[[], None] | None = None,
    ) -> None:
        r_ring = 30.0
        r_cap = 21.0
        ring_tag = f"knob_outer_{enc_code}"
        push_tag = f"knob_push_{enc_code}"

        # Recessed socket + cobalt-blue LED halo ring
        canvas.create_oval(
            cx - r_ring - 2, cy - r_ring - 2, cx + r_ring + 2, cy + r_ring + 2,
            fill="#0b0d12", outline="#383e4a", width=1.2, tags=ring_tag,
        )
        kb_bloom = canvas.create_oval(
            cx - 27.5, cy - 27.5, cx + 27.5, cy + 27.5,
            fill="", outline=PAL_BLUE_BLOOM, width=7.0, tags=ring_tag,
        )
        kb_mid = canvas.create_oval(
            cx - 27.0, cy - 27.0, cx + 27.0, cy + 27.0,
            fill="", outline=PAL_BLUE_MID, width=3.8, tags=ring_tag,
        )
        kb_core = canvas.create_oval(
            cx - 27.0, cy - 27.0, cx + 27.0, cy + 27.0,
            fill="", outline=PAL_BLUE_CORE, width=1.4, tags=ring_tag,
        )
        blue_halo_items.extend([
            (kb_bloom, PAL_BLUE_BLOOM, PAL_BLUE_OFF_OUTER),
            (kb_mid, PAL_BLUE_MID, PAL_BLUE_OFF_OUTER),
            (kb_core, PAL_BLUE_CORE, PAL_BLUE_OFF_CORE),
        ])

        def on_ring_click(e: tk.Event) -> None:
            cw = e.x >= cx
            send_rotary_tick(enc_code, cw, 1, f"{knob_name} {'+' if cw else '-'}")

        canvas.tag_bind(ring_tag, "<ButtonPress-1>", on_ring_click)
        canvas.tag_bind(
            ring_tag, "<Enter>",
            lambda _e: set_hint(f"{knob_name} Rotary (enc {enc_code})  |  Scroll or click L/R ring  |  swm 107 <dir> {enc_code} 1"),
        )
        canvas.tag_bind(ring_tag, "<Leave>", lambda _e: clear_hint())

        # Matte-black 3D cylindrical knob cap (pushable!)
        canvas.create_oval(
            cx - r_cap - 1, cy - r_cap, cx + r_cap + 2, cy + r_cap + 3,
            fill="#06070a", outline="",
        )
        cap = canvas.create_oval(
            cx - r_cap, cy - r_cap, cx + r_cap, cy + r_cap,
            fill="#1c1e23", outline="#484e5a", width=1.6, tags=push_tag,
        )
        canvas.create_oval(
            cx - r_cap + 4, cy - r_cap + 4, cx + r_cap - 4, cy + r_cap - 4,
            fill="#17191e", outline="#2d323b", width=1.0, tags=push_tag,
        )
        canvas.create_arc(
            cx - r_cap + 3, cy - r_cap + 3, cx + r_cap - 3, cy + r_cap - 3,
            start=40, extent=100, style="arc", outline="#474e5c", width=1.2, tags=push_tag,
        )

        sb: list[HoldSession | None] = [None]
        cap_hov = [False]

        def norm() -> None:
            cap_hov[0] = False
            canvas.itemconfigure(cap, fill="#1c1e23", outline="#484e5a")

        def prs(_e: tk.Event) -> None:
            reset_active_visual()
            cap_hov[0] = False
            canvas.itemconfigure(cap, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE)
            set_hint(f"ACTIVE: {push_hint}", PAL_LEGEND_AMBER)
            if on_push_press is not None:
                sb[0] = on_push_press()
                active_visual_reset[0] = norm
            elif on_push_click is not None:
                on_push_click()

        def rel(_e: tk.Event) -> None:
            if sb[0] is not None:
                end_native_hold(sb[0])
                sb[0] = None
            norm()
            if active_visual_reset[0] == norm:
                active_visual_reset[0] = None

        def on_enter(_e: tk.Event) -> None:
            set_hint(push_hint)
            if sb[0] is None and not cap_hov[0]:
                cap_hov[0] = True
                canvas.itemconfigure(cap, fill="#262932")

        canvas.tag_bind(push_tag, "<Enter>", on_enter)
        canvas.tag_bind(push_tag, "<Leave>", lambda _e: (clear_hint(), norm()) if sb[0] is None else None)
        canvas.tag_bind(push_tag, "<ButtonPress-1>", prs)
        canvas.tag_bind(push_tag, "<ButtonRelease-1>", rel)

    # RHD V36 panel layout: Left = TUNE/FOLDER (PUSH SOUND), Right = VOL (PUSH ON·OFF)
    build_blue_lit_knob(
        TUNE_KNOB_CENTER[0], TUNE_KNOB_CENTER[1], 2, "TUNE/FOLDER",
        "PUSH SOUND / AUDIO (key 0x31 -> 0x1020)  |  swm 101 0x200 0x31 0  |  Scroll for TUNE",
        on_push_press=lambda: start_center_hold(0x31, "SOUND"),
    )
    build_blue_lit_knob(
        VOL_KNOB_CENTER[0], VOL_KNOB_CENTER[1], 1, "VOL",
        "PUSH ON-OFF / PUSHAUDIO  |  swm 101 0x100 0 0  |  Scroll for VOL",
        on_push_click=lambda: send_line(cmd_audio_power(0), label="PWR/AUDIO"),
    )

    # --- C2: Six Recessed Round Preset Buttons (1 2 3 ... 4 5 6) ---
    preset_xs = [118.0, 174.0, 230.0, 510.0, 566.0, 622.0]
    preset_y = 434.0
    preset_r = 12.5
    for idx, px in enumerate(preset_xs):
        key_no = 0x04 + idx
        p_tag = f"pre_{key_no:02x}"
        p_hint = f"PRESET {idx + 1} (key 0x{key_no:02x} -> 0x{0x1007 + idx:04x})  |  swm 101 0x200 0x{key_no:02x} 0"
        # Recessed gunmetal bezel socket
        canvas.create_oval(
            px - preset_r - 2.5, preset_y - preset_r - 2.5,
            px + preset_r + 2.5, preset_y + preset_r + 2.5,
            fill="#282a2e", outline="#6e7178", width=1.1,
        )
        p_oval = canvas.create_oval(
            px - preset_r, preset_y - preset_r,
            px + preset_r, preset_y + preset_r,
            fill="#14161b", outline="#3c404a", width=1.2, tags=p_tag,
        )
        p_txt = canvas.create_text(
            px, preset_y + 0.5, text=str(idx + 1),
            fill=PAL_LEGEND_WHITE, font=(ui_font, 10, "bold"), tags=p_tag,
        )
        psb: list[HoldSession | None] = [None]

        def _bind_preset(
            ov: int = p_oval,
            tx: int = p_txt,
            kn: int = key_no,
            num: int = idx + 1,
            tg: str = p_tag,
            ht: str = p_hint,
            sb: list[HoldSession | None] = psb,
        ) -> None:
            hov_flag = [False]

            def norm() -> None:
                hov_flag[0] = False
                canvas.itemconfigure(ov, fill="#14161b", outline="#3c404a")
                canvas.itemconfigure(tx, fill=PAL_LEGEND_WHITE)

            def prs(_e: tk.Event) -> None:
                reset_active_visual()
                hov_flag[0] = False
                canvas.itemconfigure(ov, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE)
                canvas.itemconfigure(tx, fill=PAL_LEGEND_AMBER)
                set_hint(f"ACTIVE: {ht}", PAL_LEGEND_AMBER)
                sb[0] = start_center_hold(kn, f"PRE {num}")
                active_visual_reset[0] = norm

            def rel(_e: tk.Event) -> None:
                if sb[0] is not None:
                    end_native_hold(sb[0])
                    sb[0] = None
                norm()
                if active_visual_reset[0] == norm:
                    active_visual_reset[0] = None

            def on_enter(_e: tk.Event) -> None:
                set_hint(ht)
                if sb[0] is None and not hov_flag[0]:
                    hov_flag[0] = True
                    canvas.itemconfigure(ov, fill=PAL_OEM_KEY_HOVER)

            canvas.tag_bind(tg, "<Enter>", on_enter)
            canvas.tag_bind(tg, "<Leave>", lambda _e: (clear_hint(), norm()) if sb[0] is None else None)
            canvas.tag_bind(tg, "<ButtonPress-1>", prs)
            canvas.tag_bind(tg, "<ButtonRelease-1>", rel)

        _bind_preset()

    # --- C3: CD / DVD Disc Slot Bar + Eject Button + Glowing Ice-Blue LED Guides ---
    canvas.create_polygon(
        _rounded_rect_points(104, 455, 636, 478, 7),
        fill="#0c0d10", outline="#73767d", width=1.3,
    )
    # Recessed disc slot slit
    canvas.create_rectangle(166, 464, 622, 469, fill="#030406", outline="#23262d", width=1)
    # Two ice-blue slot LED guide bars matching OEM CD slot illumination
    for lx1, lx2 in ((170, 206), (534, 570)):
        glow = canvas.create_rectangle(lx1 - 2, 463, lx2 + 2, 470, fill=PAL_CD_LED_GLOW, outline="")
        bar = canvas.create_rectangle(lx1, 464.5, lx2, 468.5, fill=PAL_CD_LED_ON, outline="")
        cd_led_items.append((glow, PAL_CD_LED_GLOW, "#171c24"))
        cd_led_items.append((bar, PAL_CD_LED_ON, PAL_CD_LED_OFF))

    def draw_eject_icon(cx: float, cy: float, tag: str) -> list[int]:
        return [
            canvas.create_polygon(cx, cy - 4.5, cx + 5, cy + 1, cx - 5, cy + 1, fill=PAL_LEGEND_WHITE, outline="", tags=tag),
            canvas.create_rectangle(cx - 5, cy + 2.5, cx + 5, cy + 4.5, fill=PAL_LEGEND_WHITE, outline="", tags=tag),
        ]

    make_oem_poly_button(
        _rounded_rect_points(110, 459, 156, 474, 4),
        tag="cd_eject", label="",
        hint="CD / DVD Eject  |  Direct mechanism signal (GMGR_SGNL EJECT, no swm push code)",
        smooth=True,
        on_click=lambda: append_log("[DISC] Eject switch is direct mechanism GPIO (not swm center-switch)"),
        extra_draw=draw_eject_icon,
    )

    # --- C4: Dual-Zone Climate Control (HVAC) Stadium Pod ---
    canvas.create_polygon(
        _rounded_rect_points(104, 488, 636, 574, 42, steps=8),
        fill="#0e1014", outline="#6e7178", width=1.6,
    )
    canvas.create_polygon(
        _rounded_rect_points(108, 491, 632, 571, 39, steps=8),
        fill="#15171c", outline="#2b2f38", width=1.0,
    )

    # Segmented blue-to-red temperature ring knobs (LH = enc 5, RH = enc 6)
    def build_hvac_temp_knob(
        cx: float, cy: float, enc_code: int, side_lbl: str, push_title: str, pill: bool
    ) -> None:
        r_arc = 31.0
        r_cap = 20.5
        ring_tag = f"knob_outer_{enc_code}"
        push_tag = f"knob_push_{enc_code}"

        # Continuous vivid blue left arc -> segmented hot red right arc (OEM temp dial)
        canvas.create_arc(
            cx - r_arc, cy - r_arc, cx + r_arc, cy + r_arc,
            start=94, extent=98, style="arc", outline="#2563eb", width=4.0, tags=ring_tag,
        )
        canvas.create_arc(
            cx - r_arc, cy - r_arc, cx + r_arc, cy + r_arc,
            start=98, extent=88, style="arc", outline="#38bdf8", width=1.8, tags=ring_tag,
        )
        red_cols = ("#f87171", "#ef4444", "#ef4444", "#dc2626", "#dc2626", "#b91c1c")
        for i, col in enumerate(red_cols):
            canvas.create_arc(
                cx - r_arc, cy - r_arc, cx + r_arc, cy + r_arc,
                start=86 - i * 16, extent=-12, style="arc", outline=col, width=4.0, tags=ring_tag,
            )
        canvas.create_oval(
            cx - r_arc, cy - r_arc, cx + r_arc, cy + r_arc,
            fill="", outline="#272b34", width=1.0, tags=ring_tag,
        )

        canvas.tag_bind(
            ring_tag, "<ButtonPress-1>",
            lambda e: send_rotary_tick(enc_code, e.x >= cx, 1, f"TEMP {side_lbl} {'+' if e.x >= cx else '-'}"),
        )
        canvas.tag_bind(
            ring_tag, "<Enter>",
            lambda _e: set_hint(f"HVAC Temp {side_lbl} (enc {enc_code})  |  Scroll or click L/R arc  |  swm 107 <dir> {enc_code} 1"),
        )
        canvas.tag_bind(ring_tag, "<Leave>", lambda _e: clear_hint())

        # Matte-black rotating temp knob cap
        canvas.create_oval(
            cx - r_cap - 1, cy - r_cap, cx + r_cap + 2, cy + r_cap + 3,
            fill="#06070a", outline="",
        )
        cap = canvas.create_oval(
            cx - r_cap, cy - r_cap, cx + r_cap, cy + r_cap,
            fill="#1c1f25", outline="#484e5a", width=1.5, tags=push_tag,
        )
        canvas.create_oval(
            cx - r_cap + 4, cy - r_cap + 4, cx + r_cap - 4, cy + r_cap - 4,
            fill="#17191e", outline="#2d323b", width=1.0, tags=push_tag,
        )

        # PUSH CLEAN (bottom-right of LH knob) / PUSH AUTO (bottom-left of RH knob)
        lx = cx + 40.0 if side_lbl == "LH" else cx - 40.0
        canvas.create_text(lx, cy + 16, text="PUSH", fill="#cbd5e1", font=(ui_font, 7, "bold"), tags=push_tag)
        if pill:
            canvas.create_polygon(
                _rounded_rect_points(lx - 17, cy + 22, lx + 17, cy + 33, 5),
                fill="#e2e8f0", outline="", tags=push_tag,
            )
            canvas.create_text(lx, cy + 27.5, text=push_title, fill="#111827", font=(ui_font, 6, "bold"), tags=push_tag)
        else:
            canvas.create_text(lx, cy + 28, text=push_title, fill=PAL_LEGEND_WHITE, font=(ui_font, 9, "bold"), tags=push_tag)

        def on_push(_e: tk.Event) -> None:
            key_state = "clean" if pill else "auto"
            hvac_led_state[key_state] = not hvac_led_state[key_state]
            canvas.itemconfigure(cap, fill=PAL_OEM_KEY_PRESS, outline=PAL_OEM_KEY_PRESS_EDGE)
            append_log(f"[HVAC] PUSH {push_title} (AC-amp M-CAN switch; rotate knob for swm 107 <dir> {enc_code} 1)")

        def on_rel(_e: tk.Event) -> None:
            canvas.itemconfigure(cap, fill="#1c1f25", outline="#484e5a")

        canvas.tag_bind(push_tag, "<Enter>", lambda _e: set_hint(f"HVAC PUSH {push_title}  |  Scroll knob for Temp {side_lbl} (swm 107 <dir> {enc_code} 1)"))
        canvas.tag_bind(push_tag, "<Leave>", lambda _e: clear_hint())
        canvas.tag_bind(push_tag, "<ButtonPress-1>", on_push)
        canvas.tag_bind(push_tag, "<ButtonRelease-1>", on_rel)

    build_hvac_temp_knob(HVAC_LH_KNOB_CENTER[0], HVAC_LH_KNOB_CENTER[1], 5, "LH", "CLEAN", True)
    build_hvac_temp_knob(HVAC_RH_KNOB_CENTER[0], HVAC_RH_KNOB_CENTER[1], 6, "RH", "AUTO", False)

    # Center 4x2 HVAC Button Matrix (Fan +/- emit live swm 107 encoder 7 ticks!)
    def draw_fan_icon(cx: float, cy: float, tag: str, plus: bool) -> list[int]:
        ids: list[int] = []
        fx = cx - 10.0
        for ang in (20, 110, 200, 290):
            r1 = math.radians(ang)
            r2 = math.radians(ang + 48)
            ids.append(
                canvas.create_polygon(
                    fx, cy,
                    fx + 7.5 * math.cos(r1), cy + 7.5 * math.sin(r1),
                    fx + 7.5 * math.cos(r2), cy + 7.5 * math.sin(r2),
                    fill=PAL_LEGEND_WHITE, outline="", tags=tag,
                )
            )
        ids.append(canvas.create_oval(fx - 2, cy - 2, fx + 2, cy + 2, fill="#15171c", outline="", tags=tag))
        sx = cx + 11.0
        ids.append(canvas.create_line(sx - 4.5, cy, sx + 4.5, cy, fill=PAL_LEGEND_WHITE, width=2.0, tags=tag))
        if plus:
            ids.append(canvas.create_line(sx, cy - 4.5, sx, cy + 4.5, fill=PAL_LEGEND_WHITE, width=2.0, tags=tag))
        return ids

    def draw_front_defrost(cx: float, cy: float, tag: str) -> list[int]:
        ids: list[int] = [
            canvas.create_arc(
                cx - 14, cy - 8, cx + 14, cy + 12,
                start=28, extent=124, style="arc", outline=PAL_LEGEND_WHITE, width=1.4, tags=tag,
            ),
            canvas.create_line(cx - 12.2, cy - 3.0, cx - 7.5, cy + 5.2, fill=PAL_LEGEND_WHITE, width=1.4, tags=tag),
            canvas.create_line(cx + 12.2, cy - 3.0, cx + 7.5, cy + 5.2, fill=PAL_LEGEND_WHITE, width=1.4, tags=tag),
            canvas.create_arc(
                cx - 11, cy + 2.5, cx + 11, cy + 10.5,
                start=35, extent=110, style="arc", outline=PAL_LEGEND_WHITE, width=1.4, tags=tag,
            ),
        ]
        for dx in (-4.5, 0.0, 4.5):
            ids.append(
                canvas.create_line(
                    cx + dx, cy + 7.5, cx + dx - 1.2, cy + 2, cx + dx + 1.2, cy - 3, cx + dx, cy - 8,
                    fill=PAL_LEGEND_WHITE, width=1.2, tags=tag,
                )
            )
            ids.append(
                canvas.create_polygon(
                    cx + dx, cy - 9.5, cx + dx - 2.0, cy - 6.5, cx + dx + 2.0, cy - 6.5,
                    fill=PAL_LEGEND_WHITE, outline="", tags=tag,
                )
            )
        return ids

    def draw_rear_defrost(cx: float, cy: float, tag: str) -> list[int]:
        ids: list[int] = [
            canvas.create_polygon(
                _rounded_rect_points(cx - 10.5, cy - 5.5, cx + 10.5, cy + 5.5, 2.5),
                fill="", outline=PAL_LEGEND_WHITE, width=1.4, tags=tag,
            ),
        ]
        for dx in (-4.5, 0.0, 4.5):
            ids.append(
                canvas.create_line(
                    cx + dx, cy + 8, cx + dx - 1.2, cy + 2.5, cx + dx + 1.2, cy - 2.5, cx + dx, cy - 7.5,
                    fill=PAL_LEGEND_WHITE, width=1.2, tags=tag,
                )
            )
            ids.append(
                canvas.create_polygon(
                    cx + dx, cy - 9.2, cx + dx - 2.0, cy - 6.2, cx + dx + 2.0, cy - 6.2,
                    fill=PAL_LEGEND_WHITE, outline="", tags=tag,
                )
            )
        return ids

    recirc_led_ids: list[int] = []

    def draw_recirc_fresh(cx: float, cy: float, tag: str) -> list[int]:
        ids: list[int] = []
        # Left mini car (recirc) & right mini car (fresh air)
        for ox in (cx - 15.0, cx + 15.0):
            ids.append(
                canvas.create_polygon(
                    ox - 10, cy + 2, ox - 8, cy - 3, ox - 3, cy - 6, ox + 5, cy - 6, ox + 10, cy - 2, ox + 10, cy + 2,
                    fill="", outline=PAL_LEGEND_WHITE, width=1.2, tags=tag,
                )
            )
        # Recirc arrow inside left car & outside-in arrow on right car
        ids.append(canvas.create_arc(cx - 19, cy - 4, cx - 11, cy + 2, start=0, extent=250, style="arc", outline=PAL_LEGEND_WHITE, width=1.1, tags=tag))
        ids.append(canvas.create_line(cx + 8, cy - 8, cx + 16, cy - 1, fill=PAL_LEGEND_WHITE, width=1.2, tags=tag))
        l1 = canvas.create_rectangle(cx - 21, cy + 9, cx - 9, cy + 11.5, fill=PAL_LEGEND_AMBER, outline="", tags=tag)
        l2 = canvas.create_rectangle(cx + 9, cy + 9, cx + 21, cy + 11.5, fill="#334155", outline="", tags=tag)
        recirc_led_ids.extend((l1, l2))
        ids.extend((l1, l2))
        return ids

    def toggle_recirc() -> None:
        hvac_led_state["recirc"] = not hvac_led_state["recirc"]
        if len(recirc_led_ids) == 2:
            canvas.itemconfigure(recirc_led_ids[0], fill=PAL_LEGEND_AMBER if hvac_led_state["recirc"] else "#334155")
            canvas.itemconfigure(recirc_led_ids[1], fill="#334155" if hvac_led_state["recirc"] else PAL_LEGEND_AMBER)
        mode_str = "RECIRC" if hvac_led_state["recirc"] else "FRESH"
        append_log(f"[HVAC] Air intake {mode_str} (AC-amp M-CAN switch, no swm push code)")

    hvac_matrix = [
        (0, 0, "hvac_mode", "MODE", "HVAC MODE (AC-amp M-CAN switch, no swm push code)",
         lambda: append_log("[HVAC] MODE (AC-amp M-CAN switch, no swm push code)"), None),
        (0, 1, "hvac_recirc", "", "HVAC Recirc / Fresh Air (AC-amp M-CAN switch)",
         toggle_recirc, draw_recirc_fresh),
        (1, 0, "hvac_fan_up", "", "HVAC Fan +1 (enc 7 CW)  |  swm 107 0 7 1",
         lambda: send_rotary_tick(7, True, 1, "FAN +"), lambda cx, cy, tg: draw_fan_icon(cx, cy, tg, True)),
        (1, 1, "hvac_fan_dn", "", "HVAC Fan -1 (enc 7 CCW)  |  swm 107 1 7 1",
         lambda: send_rotary_tick(7, False, 1, "FAN -"), lambda cx, cy, tg: draw_fan_icon(cx, cy, tg, False)),
        (2, 0, "hvac_fdef", "", "HVAC Front Defrost (AC-amp M-CAN switch, no swm push code)",
         lambda: append_log("[HVAC] Front Defrost (AC-amp M-CAN switch, no swm push code)"), draw_front_defrost),
        (2, 1, "hvac_rdef", "", "HVAC Rear Defogger (AC-amp M-CAN switch, no swm push code)",
         lambda: append_log("[HVAC] Rear Defogger (AC-amp M-CAN switch, no swm push code)"), draw_rear_defrost),
        (3, 0, "hvac_ac", "A/C", "HVAC A/C (AC-amp M-CAN switch, no swm push code)",
         lambda: append_log("[HVAC] A/C (AC-amp M-CAN switch, no swm push code)"), None),
        (3, 1, "hvac_off", "OFF", "HVAC OFF (AC-amp M-CAN switch, no swm push code)",
         lambda: append_log("[HVAC] OFF (AC-amp M-CAN switch, no swm push code)"), None),
    ]
    for col, row, tag, lbl, hint, click_fn, extra in hvac_matrix:
        hx1 = 224 + col * 74
        hy1 = 496 + row * 37
        make_oem_poly_button(
            _rounded_rect_points(hx1, hy1, hx1 + 70, hy1 + 33, 5),
            tag=tag, label=lbl, hint=hint,
            smooth=True, font_size=10,
            fill_norm="#191c22", outline_norm="#323742",
            on_click=click_fn, extra_draw=extra,
        )

    # --- Dynamic Rotating Knurl / Index Indicators (allocated ONCE, 1-item coords update) ---
    knob_pip_geom: dict[int, tuple[float, float, float]] = {
        2: (TUNE_KNOB_CENTER[0], TUNE_KNOB_CENTER[1], 14.0),
        1: (VOL_KNOB_CENTER[0], VOL_KNOB_CENTER[1], 14.0),
        5: (HVAC_LH_KNOB_CENTER[0], HVAC_LH_KNOB_CENTER[1], 13.5),
        6: (HVAC_RH_KNOB_CENTER[0], HVAC_RH_KNOB_CENTER[1], 13.5),
    }

    # Static dark knurl ticks around the Menu Dial + single moving amber index tick
    for i in range(24):
        a = math.radians(i * 15.0)
        canvas.create_line(
            dcx + 58.5 * math.cos(a), dcy + 58.5 * math.sin(a),
            dcx + 63.8 * math.cos(a), dcy + 63.8 * math.sin(a),
            fill="#525b6b", width=1.0, tags="knob_ring_0",
        )
    dial_marker_id = canvas.create_line(
        dcx + 58.0, dcy, dcx + 64.2, dcy,
        fill=PAL_LEGEND_AMBER, width=2.2, tags="knob_ring_0",
    )
    knob_indicator_ids[0].append(dial_marker_id)
    canvas.tag_bind("knob_ring_0", "<ButtonPress-1>", on_menu_dial_click)

    for code, (cx, cy, r_pip) in knob_pip_geom.items():
        a = math.radians(-90.0)
        px = cx + r_pip * math.cos(a)
        py = cy + r_pip * math.sin(a)
        pip = canvas.create_oval(
            px - 2.0, py - 2.0, px + 2.0, py + 2.0,
            fill="#94a3b8", outline="", tags=f"knob_push_{code}",
        )
        knob_indicator_ids[code].append(pip)

    def update_knob_indicator(code: int) -> None:
        if code == 0:
            a = math.radians(dial_angles[0])
            ca, sa = math.cos(a), math.sin(a)
            canvas.coords(dial_marker_id, dcx + 58.0 * ca, dcy + 58.0 * sa, dcx + 64.2 * ca, dcy + 64.2 * sa)
        elif code in knob_pip_geom:
            cx, cy, r_pip = knob_pip_geom[code]
            a = math.radians(dial_angles[code] - 90.0)
            px = cx + r_pip * math.cos(a)
            py = cy + r_pip * math.sin(a)
            canvas.coords(knob_indicator_ids[code][0], px - 2.0, py - 2.0, px + 2.0, py + 2.0)

    # Mouse-wheel binding across ALL 5 physical rotary knobs
    def on_knob_wheel(code: int, name: str, cw: bool) -> None:
        now = time.monotonic()
        if now - last_wheel_ts[code] < 0.055:
            return
        last_wheel_ts[code] = now
        send_rotary_tick(code, cw, 1, f"{name} {'+' if cw else '-'}")

    def _dispatch_wheel(x: float, y: float, cw: bool) -> None:
        if math.hypot(x - dcx, y - dcy) <= DIAL_OUTER_RADIUS + 8:
            on_knob_wheel(0, "DIAL", cw)
        elif math.hypot(x - TUNE_KNOB_CENTER[0], y - TUNE_KNOB_CENTER[1]) <= 36.0:
            on_knob_wheel(2, "TUNE", cw)
        elif math.hypot(x - VOL_KNOB_CENTER[0], y - VOL_KNOB_CENTER[1]) <= 36.0:
            on_knob_wheel(1, "VOL", cw)
        elif math.hypot(x - HVAC_LH_KNOB_CENTER[0], y - HVAC_LH_KNOB_CENTER[1]) <= 35.0:
            on_knob_wheel(5, "TEMP LH", cw)
        elif math.hypot(x - HVAC_RH_KNOB_CENTER[0], y - HVAC_RH_KNOB_CENTER[1]) <= 35.0:
            on_knob_wheel(6, "TEMP RH", cw)

    canvas.bind("<MouseWheel>", lambda e: _dispatch_wheel(e.x, e.y, e.delta > 0))
    canvas.bind("<Button-4>", lambda e: _dispatch_wheel(e.x, e.y, True))
    canvas.bind("<Button-5>", lambda e: _dispatch_wheel(e.x, e.y, False))

    # Periodic hazard blink animation (runs ONLY while hazard is active)
    def tick_hazard_blink() -> None:
        if not hazard_blinking[0]:
            return
        hazard_phase[0] = not hazard_phase[0]
        col = PAL_HAZARD_FLASH if hazard_phase[0] else PAL_HAZARD_OFF
        for tid in hazard_tri_ids:
            canvas.itemconfigure(tid, outline=col)
        root.after(450, tick_hazard_blink)

    # ================= TAB 2 & TAB 3: LAZY-BUILT ON FIRST VISIT =================
    # Defer creating 110+ native Aqua ttk.Button widgets until the user switches
    # to All Keys / Service so initial startup stays instant.
    tabs_built = {"all": False, "service": False}

    def bind_ttk_hold_button(
        btn: ttk.Button,
        press_fn: Callable[[], HoldSession | None],
    ) -> None:
        sb: list[HoldSession | None] = [None]

        def _p(_e: tk.Event) -> None:
            sb[0] = press_fn()

        def _r(_e: tk.Event) -> None:
            if sb[0] is not None:
                end_native_hold(sb[0])
                sb[0] = None

        btn.bind("<ButtonPress-1>", _p)
        btn.bind("<ButtonRelease-1>", _r)

    def build_tab_all() -> None:
        if tabs_built["all"]:
            return
        tabs_built["all"] = True
        all_canvas = tk.Canvas(tab_all, highlightthickness=0)
        all_scroll = ttk.Scrollbar(tab_all, orient="vertical", command=all_canvas.yview)
        all_inner = ttk.Frame(all_canvas)
        all_inner.bind(
            "<Configure>",
            lambda _e: all_canvas.configure(scrollregion=all_canvas.bbox("all")),
        )
        all_canvas.create_window((0, 0), window=all_inner, anchor="nw")
        all_canvas.configure(yscrollcommand=all_scroll.set)
        all_canvas.pack(side="left", fill="both", expand=True)
        all_scroll.pack(side="right", fill="y")

        t7_box = ttk.LabelFrame(
            all_inner, text="V36 Table[7] Active Keys (33 keys - hold natively)", padding=6
        )
        t7_box.pack(fill="x", pady=(0, 8))
        for idx, (key_no, ev_id, label) in enumerate(TABLE7_KEYS):
            r, c = divmod(idx, 5)
            b = ttk.Button(t7_box, text=f"{label}\n0x{key_no:02x} ({ev_id:#06x})", width=14)
            b.grid(row=r, column=c, padx=2, pady=2, sticky="ew")
            bind_ttk_hold_button(b, lambda k=key_no, l=label: start_center_hold(k, l))

        t11_box = ttk.LabelFrame(
            all_inner,
            text="Extended Table[11] Keys (requires `switch 3 0 0xd0` if inactive on Table[7])",
            padding=6,
        )
        t11_box.pack(fill="x", pady=(0, 8))
        for idx, (key_no, ev_id) in enumerate(TABLE11_EXTRA_KEYS):
            r, c = divmod(idx, 6)
            b = ttk.Button(t11_box, text=f"0x{key_no:02x} ({ev_id:#06x})", width=12)
            b.grid(row=r, column=c, padx=2, pady=2, sticky="ew")
            bind_ttk_hold_button(b, lambda k=key_no: start_center_hold(k, f"KEY 0x{k:02x}"))

        str_box = ttk.LabelFrame(all_inner, text="Steering Wheel SW (swm 103 0x100 - hold natively)", padding=6)
        str_box.pack(fill="x", pady=(0, 8))
        for idx, (key_no, ev_id) in enumerate(STEERING_KEYS):
            r, c = divmod(idx, 6)
            b = ttk.Button(str_box, text=f"0x{key_no:02x} ({ev_id:#06x})", width=12)
            b.grid(row=r, column=c, padx=2, pady=2, sticky="ew")
            bind_ttk_hold_button(b, lambda k=key_no: start_steering_hold(k, f"STR 0x{k:02x}"))

        hvac_box = ttk.LabelFrame(all_inner, text="HVAC Rotary Encoders (swm 107)", padding=6)
        hvac_box.pack(fill="x")
        for idx, (enc_code, name) in enumerate(ROTARY_ENCODERS[3:]):
            ttk.Label(hvac_box, text=name, width=14).grid(row=idx, column=0, sticky="w", padx=4, pady=2)
            ttk.Button(
                hvac_box, text="-", width=5, command=lambda ec=enc_code, n=name: send_rotary_tick(ec, False, 1, n)
            ).grid(row=idx, column=1, padx=2, pady=2)
            ttk.Button(
                hvac_box, text="+", width=5, command=lambda ec=enc_code, n=name: send_rotary_tick(ec, True, 1, n)
            ).grid(row=idx, column=2, padx=2, pady=2)

    def build_tab_service() -> None:
        if tabs_built["service"]:
            return
        tabs_built["service"] = True
        svc_box = ttk.LabelFrame(tab_service, text="Verified Console Commands", padding=6)
        svc_box.pack(fill="x", pady=(0, 8))
        for idx, (label, cmd_str, desc) in enumerate(SERVICE_COMMANDS):
            r, c = divmod(idx, 3)
            ttk.Button(
                svc_box,
                text=f"{label}\n({desc})",
                command=lambda cs=cmd_str, l=label: send_line(cs, label=l),
            ).grid(row=r, column=c, padx=3, pady=3, sticky="ew")
        for c in range(3):
            svc_box.columnconfigure(c, weight=1)

        danger_box = ttk.LabelFrame(tab_service, text="Power / Reboot (Confirmation Required)", padding=6)
        danger_box.pack(fill="x")

        def confirm_reboot() -> None:
            if messagebox.askyesno("Confirm 08IT Reboot", "Send `usbrb 0` to reboot the 08IT unit?"):
                send_line("usbrb 0", label="REBOOT")

        ttk.Button(danger_box, text="Reboot 08IT (usbrb 0)", command=confirm_reboot).pack(side="left", padx=4)

    def on_tab_changed(_event: tk.Event) -> None:
        cur_tab = nb.select()
        if cur_tab == str(tab_all):
            build_tab_all()
        elif cur_tab == str(tab_service):
            build_tab_service()

    nb.bind("<<NotebookTabChanged>>", on_tab_changed)

    # ================= BOTTOM: CUSTOM CMD + LOG =================
    cmd_bar = ttk.Frame(root, padding=(8, 2, 8, 2))
    cmd_bar.pack(fill="x")

    ttk.Label(cmd_bar, text="xanavi>").pack(side="left")
    cmd_entry = ttk.Entry(cmd_bar, textvariable=custom_cmd_var)
    cmd_entry.pack(side="left", fill="x", expand=True, padx=(4, 4))

    def on_send_custom(_event: tk.Event | None = None) -> None:
        line = custom_cmd_var.get().strip()
        if not line:
            return
        if not cmd_history or cmd_history[-1] != line:
            cmd_history.append(line)
        history_idx[0] = len(cmd_history)
        custom_cmd_var.set("")
        send_line(line)

    def on_history_up(_event: tk.Event) -> str:
        if cmd_history and history_idx[0] > 0:
            history_idx[0] -= 1
            custom_cmd_var.set(cmd_history[history_idx[0]])
        return "break"

    def on_history_down(_event: tk.Event) -> str:
        if cmd_history and history_idx[0] < len(cmd_history) - 1:
            history_idx[0] += 1
            custom_cmd_var.set(cmd_history[history_idx[0]])
        else:
            history_idx[0] = len(cmd_history)
            custom_cmd_var.set("")
        return "break"

    cmd_entry.bind("<Return>", on_send_custom)
    cmd_entry.bind("<Up>", on_history_up)
    cmd_entry.bind("<Down>", on_history_down)

    ttk.Button(cmd_bar, text="Send", width=7, command=on_send_custom).pack(side="left", padx=(0, 4))

    def clear_log() -> None:
        log_text.configure(state="normal")
        log_text.delete("1.0", "end")
        log_text.configure(state="disabled")

    ttk.Button(cmd_bar, text="Clear", width=6, command=clear_log).pack(side="left")

    log_frame = ttk.Frame(root, padding=(8, 0, 8, 6))
    log_frame.pack(fill="both", expand=False)
    log_text = tk.Text(log_frame, height=4, state="disabled", wrap="none", font=(mono_font, 10))
    log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=log_text.yview)
    log_text.configure(yscrollcommand=log_scroll.set)
    log_text.pack(side="left", fill="both", expand=True)
    log_scroll.pack(side="right", fill="y")

    # Safety release if window loses focus while holding a button
    def on_focus_out(event: tk.Event) -> None:
        if event.widget is not root:
            return
        end_native_hold()
        reset_active_visual()
        if touch_active[0]:
            touch_active[0] = False
            canvas.itemconfigure(tp_bg, fill="#0b1220")
            canvas.coords(tp_ripple, -20, -20, -20, -20)
            canvas.coords(tp_dot, -20, -20, -20, -20)

    root.bind("<FocusOut>", on_focus_out)

    # Global keyboard shortcuts (disabled when typing in Entry / Combobox)
    def quick_tap_center(key_no: int, label: str) -> None:
        steps = [CommandStep(cmd_center_push(key_no, 0))]
        if fast_release_var.get():
            steps.append(CommandStep(cmd_push_release(sw_code_center(key_no))))
        enqueue_burst(steps, label=label)

    def quick_tap_dpad(direction: int, label: str) -> None:
        steps = [CommandStep(cmd_dpad(direction, 0))]
        if fast_release_var.get():
            steps.append(CommandStep(cmd_push_release(sw_code_dpad(direction))))
        enqueue_burst(steps, label=label)

    def on_key(event: tk.Event) -> None:
        if isinstance(root.focus_get(), (ttk.Entry, tk.Entry, ttk.Combobox)):
            return
        ks = event.keysym
        if ks == "Up":
            quick_tap_dpad(0, "UP")
        elif ks == "Right":
            quick_tap_dpad(2, "RIGHT")
        elif ks == "Down":
            quick_tap_dpad(4, "DOWN")
        elif ks == "Left":
            quick_tap_dpad(6, "LEFT")
        elif ks == "Return":
            quick_tap_center(0x00, "ENTER")
        elif ks in ("Escape", "BackSpace"):
            quick_tap_center(0x01, "BACK")
        elif ks == "bracketleft":
            send_rotary_tick(0, False, 1, "DIAL -1")
        elif ks == "bracketright":
            send_rotary_tick(0, True, 1, "DIAL +1")
        elif ks == "minus":
            send_rotary_tick(1, False, 1, "VOL -")
        elif ks in ("equal", "plus"):
            send_rotary_tick(1, True, 1, "VOL +")
        elif ks.lower() == "m":
            quick_tap_center(0x0C, "MAP")
        elif ks.lower() == "f":
            send_line(cmd_mfd_event(0), label="MFD")

    root.bind_all("<KeyPress>", on_key)

    def on_close() -> None:
        end_native_hold()
        work_q.put(None)
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)

    refresh_ports()
    update_analog_clock()
    append_log("Ready. Hold any button or touchscreen natively; serial port closes immediately on release.")
    poll_results()
    root.mainloop()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Realistic V36 08IT serial control panel with native press/hold/release."
    )
    parser.add_argument("--port", help="Serial device path (default: auto-detect /dev/cu.usbmodem*)")
    parser.add_argument(
        "--baud",
        type=int,
        default=DEFAULT_BAUD_RATE,
        help=f"Baud rate for UART adapters (default: {DEFAULT_BAUD_RATE})",
    )
    parser.add_argument(
        "--send",
        action="append",
        help="Send one or more raw console commands in CLI mode without launching the GUI",
    )
    parser.add_argument(
        "--no-wait",
        action="store_true",
        help="Do not wait for `xanavi>` reply in --send CLI mode",
    )
    args = parser.parse_args(argv)

    if args.send:
        port = args.port or (discover_serial_ports()[0] if discover_serial_ports() else "")
        res = send_serial_burst(
            port,
            [CommandStep(line) for line in args.send],
            baud_rate=args.baud,
            wait_reply=not args.no_wait,
        )
        if res.response:
            print(res.response)
        if not res.ok:
            print(f"error: {res.error}", file=sys.stderr)
            return 1
        return 0

    return launch_gui(initial_port=args.port, initial_baud=args.baud)


if __name__ == "__main__":
    raise SystemExit(main())

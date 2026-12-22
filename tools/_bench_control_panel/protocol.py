"""08IT switch tables, geometry constants, command builders, and session dataclasses."""

from __future__ import annotations

from dataclasses import dataclass, field
import threading
import time
from typing import TYPE_CHECKING

from tools.serial_transport import discover_08it_serial_ports

if TYPE_CHECKING:
    from collections.abc import Callable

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
# Each entry stores key_no, event_id, and display label.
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
    (0x13, 0x1065),
    (0x14, 0x103A),
    (0x15, 0x105B),
    (0x16, 0x105E),
    (0x17, 0x1066),
    (0x18, 0x1031),
    (0x1B, 0x101F),
    (0x1C, 0x1020),
    (0x1D, 0x1021),
    (0x1E, 0x1022),
    (0x1F, 0x1059),
    (0x20, 0x1058),
    (0x24, 0x105A),
    (0x25, 0x106C),
    (0x26, 0x1028),
    (0x27, 0x1060),
    (0x28, 0x1042),
    (0x29, 0x1061),
    (0x2A, 0x102D),
    (0x2C, 0x1030),
    (0x2D, 0x102F),
    (0x2E, 0x1067),
    (0x2F, 0x1068),
    (0x30, 0x106A),
    (0x35, 0x103F),
    (0x36, 0x1040),
    (0x39, 0x103E),
    (0x3A, 0x103D),
    (0x3B, 0x1071),
    (0x3E, 0x1024),
    (0x44, 0x105D),
    (0x45, 0x1055),
    (0x46, 0x1056),
    (0x49, 0x1063),
    (0x4A, 0x1064),
    (0x4B, 0x105F),
    (0x4E, 0x106B),
)

# Steering wheel keys (`swm 103 0x100 <key_no> <hold>` -> table 0x09ec80a4).
STEERING_KEYS: tuple[tuple[int, int], ...] = (
    (0x00, 0x1092),
    (0x01, 0x1093),
    (0x02, 0x1094),
    (0x03, 0x1095),
    (0x04, 0x1096),
    (0x05, 0x1097),
    (0x06, 0x1098),
    (0x07, 0x1099),
    (0x08, 0x10B1),
    (0x09, 0x10B2),
    (0x0A, 0x10AB),
    (0x0B, 0x10AC),
    (0x0C, 0x10A9),
    (0x0D, 0x10AA),
    (0x0E, 0x109A),
    (0x0F, 0x109C),
    (0x10, 0x10A8),
    (0x11, 0x10AD),
    (0x13, 0x10A7),
    (0x14, 0x109F),
    (0x15, 0x109E),
    (0x16, 0x10AE),
    (0x17, 0x10AF),
    (0x18, 0x10B0),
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
    return (
        f"call 0x{IOM_SW_PUSH_NOTIFY_VA:08x},10,{IOM_SW_PUSH_DEV_TYPE},0x{sw_code:08x}"
    )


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


def cmd_rotary(encoder_code: int, clockwise: bool, steps: int = 1) -> str:  # noqa: FBT001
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
    if (
        len(parts) >= 5
        and parts[0] == "swm"
        and parts[1] in {"101", "102", "103", "104"}
    ):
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

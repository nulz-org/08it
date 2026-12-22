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

Usage:
  uv run python tools/bench_control_panel.py
  uv run python tools/bench_control_panel.py --port /dev/cu.usbmodem80301
  uv run python tools/bench_control_panel.py --port /dev/cu.usbmodem80301 --send "ver"
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import TYPE_CHECKING

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools._bench_control_panel.geometry import (  # noqa: E402
    PAL_BG,
    PAL_BLUE_BLOOM,
    PAL_BLUE_CORE,
    PAL_BLUE_MID,
    PAL_BLUE_OFF_CORE,
    PAL_BLUE_OFF_OUTER,
    PAL_CD_LED_GLOW,
    PAL_CD_LED_OFF,
    PAL_CD_LED_ON,
    PAL_GUNMETAL_BASE,
    PAL_GUNMETAL_DARK,
    PAL_GUNMETAL_RIM,
    PAL_GUNMETAL_TOP,
    PAL_HAZARD_FLASH,
    PAL_HAZARD_OFF,
    PAL_HAZARD_ON,
    PAL_HOOD,
    PAL_HOOD_RIM,
    PAL_LEGEND_AMBER,
    PAL_LEGEND_CYAN,
    PAL_LEGEND_DIM,
    PAL_LEGEND_GTR,
    PAL_LEGEND_WHITE,
    PAL_OEM_KEY,
    PAL_OEM_KEY_EDGE,
    PAL_OEM_KEY_HOVER,
    PAL_OEM_KEY_PRESS,
    PAL_OEM_KEY_PRESS_EDGE,
    PAL_SILVER_BASE,
    PAL_SILVER_CAVITY,
    PAL_SILVER_DARK,
    PAL_SILVER_LIGHT,
    PAL_SILVER_MID,
)
from tools._bench_control_panel.protocol import (  # noqa: E402
    CANVAS_HEIGHT,
    CANVAS_WIDTH,
    DEFAULT_BAUD_RATE,
    DIAL_CENTER,
    DIAL_OUTER_RADIUS,
    HOLD_KEEPALIVE_INTERVAL_S,
    HVAC_LH_KNOB_CENTER,
    HVAC_RH_KNOB_CENTER,
    IOM_SW_PUSH_DEV_TYPE,
    IOM_SW_PUSH_NOTIFY_VA,
    MAX_CONSOLE_LINE_BYTES,
    MAX_HOLD_DURATION_S,
    MFD_DIRECT_EVENTS,
    ROOT_PROMPT,
    ROTARY_ENCODERS,
    SCREEN_HEIGHT,
    SCREEN_WIDTH,
    SERVICE_COMMANDS,
    STEERING_KEYS,
    TABLE7_KEYS,
    TABLE11_EXTRA_KEYS,
    TUNE_KNOB_CENTER,
    VOL_KNOB_CENTER,
    BurstResult,
    CommandStep,
    HoldSession,
    SerialBurstError,
    cmd_audio_power,
    cmd_center_push,
    cmd_dpad,
    cmd_mfd_event,
    cmd_push_release,
    cmd_rotary,
    cmd_steering_push,
    cmd_touch_press,
    cmd_touch_release,
    cmd_touch_tap,
    discover_serial_ports,
    encode_console_line,
    estimate_step_timeout,
    sw_code_center,
    sw_code_dpad,
    sw_code_steering,
)
from tools._bench_control_panel.serial_io import (  # noqa: E402
    RawTtyHandle,
    execute_hold_session,
    send_serial_burst,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

__all__ = [
    "CANVAS_HEIGHT",
    "CANVAS_WIDTH",
    "DEFAULT_BAUD_RATE",
    "DIAL_CENTER",
    "DIAL_OUTER_RADIUS",
    "HOLD_KEEPALIVE_INTERVAL_S",
    "HVAC_LH_KNOB_CENTER",
    "HVAC_RH_KNOB_CENTER",
    "IOM_SW_PUSH_DEV_TYPE",
    "IOM_SW_PUSH_NOTIFY_VA",
    "MAX_CONSOLE_LINE_BYTES",
    "MAX_HOLD_DURATION_S",
    "MFD_DIRECT_EVENTS",
    "PAL_BG",
    "PAL_BLUE_BLOOM",
    "PAL_BLUE_CORE",
    "PAL_BLUE_MID",
    "PAL_BLUE_OFF_CORE",
    "PAL_BLUE_OFF_OUTER",
    "PAL_CD_LED_GLOW",
    "PAL_CD_LED_OFF",
    "PAL_CD_LED_ON",
    "PAL_GUNMETAL_BASE",
    "PAL_GUNMETAL_DARK",
    "PAL_GUNMETAL_RIM",
    "PAL_GUNMETAL_TOP",
    "PAL_HAZARD_FLASH",
    "PAL_HAZARD_OFF",
    "PAL_HAZARD_ON",
    "PAL_HOOD",
    "PAL_HOOD_RIM",
    "PAL_LEGEND_AMBER",
    "PAL_LEGEND_CYAN",
    "PAL_LEGEND_DIM",
    "PAL_LEGEND_GTR",
    "PAL_LEGEND_WHITE",
    "PAL_OEM_KEY",
    "PAL_OEM_KEY_EDGE",
    "PAL_OEM_KEY_HOVER",
    "PAL_OEM_KEY_PRESS",
    "PAL_OEM_KEY_PRESS_EDGE",
    "PAL_SILVER_BASE",
    "PAL_SILVER_CAVITY",
    "PAL_SILVER_DARK",
    "PAL_SILVER_LIGHT",
    "PAL_SILVER_MID",
    "ROOT",
    "ROOT_PROMPT",
    "ROTARY_ENCODERS",
    "SCREEN_HEIGHT",
    "SCREEN_WIDTH",
    "SERVICE_COMMANDS",
    "STEERING_KEYS",
    "TABLE7_KEYS",
    "TABLE11_EXTRA_KEYS",
    "TUNE_KNOB_CENTER",
    "VOL_KNOB_CENTER",
    "BurstResult",
    "CommandStep",
    "HoldSession",
    "RawTtyHandle",
    "SerialBurstError",
    "cmd_audio_power",
    "cmd_center_push",
    "cmd_dpad",
    "cmd_mfd_event",
    "cmd_push_release",
    "cmd_rotary",
    "cmd_steering_push",
    "cmd_touch_press",
    "cmd_touch_release",
    "cmd_touch_tap",
    "discover_serial_ports",
    "encode_console_line",
    "estimate_step_timeout",
    "execute_hold_session",
    "launch_gui",
    "main",
    "send_serial_burst",
    "sw_code_center",
    "sw_code_dpad",
    "sw_code_steering",
]


def _dispatch_serial_burst(
    port: str,
    steps: Sequence[CommandStep],
    *,
    baud_rate: int = DEFAULT_BAUD_RATE,
    wait_reply: bool = True,
    label: str = "",
) -> BurstResult:
    """Resolve `send_serial_burst` via module globals so monkeypatches intercept GUI bursts."""
    return send_serial_burst(
        port,
        steps,
        baud_rate=baud_rate,
        wait_reply=wait_reply,
        label=label,
    )


def launch_gui(
    initial_port: str | None = None, initial_baud: int = DEFAULT_BAUD_RATE
) -> int:
    """Launch the realistic standalone Tkinter 08IT center-console panel."""
    from tools._bench_control_panel.gui_app import run_panel_gui  # noqa: PLC0415

    return run_panel_gui(
        initial_port=initial_port,
        initial_baud=initial_baud,
        burst_fn=_dispatch_serial_burst,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Realistic V36 08IT serial control panel with native press/hold/release."
    )
    parser.add_argument(
        "--port", help="Serial device path (default: auto-detect /dev/cu.usbmodem*)"
    )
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
        port = args.port or (
            discover_serial_ports()[0] if discover_serial_ports() else ""
        )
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

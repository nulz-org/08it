"""V36 Skyline 08IT automotive palette constants and pure 2D polygon geometry helpers."""

from __future__ import annotations

import math
from typing import TYPE_CHECKING

from tools._bench_control_panel.protocol import (
    DIAL_CENTER,
    TUNE_KNOB_CENTER,
    VOL_KNOB_CENTER,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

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


def rounded_rect_points(  # noqa: PLR0913
    x1: float, y1: float, x2: float, y2: float, r: float, *, steps: int = 4
) -> list[float]:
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


def poly_centroid(pts: Sequence[float]) -> tuple[float, float]:
    xs = pts[0::2]
    ys = pts[1::2]
    return sum(xs) / len(xs), sum(ys) / len(ys)


def circle_arc_points(  # noqa: PLR0913
    cx: float,
    cy: float,
    r: float,
    y_start: float,
    y_end: float,
    *,
    side: str,
    steps: int = 8,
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


def ellipse_arc_points(  # noqa: PLR0913
    cx: float,
    cy: float,
    rx: float,
    ry: float,
    *,
    y_start: float,
    y_end: float,
    side: str,
    steps: int = 8,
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


def mfs_outer_housing_polygon() -> list[float]:
    """Build the sculpted brushed-silver outer housing silhouette of the V36 MFS panel."""
    dcx, dcy = DIAL_CENTER
    r_arch = 86.0
    pts: list[float] = [
        104.0,
        127.0,
        292.0,
        127.0,
    ]
    for i in range(15):
        ang = math.radians(152.0 - i * (124.0 / 14.0))
        pts.extend((dcx + r_arch * math.cos(ang), dcy - r_arch * math.sin(ang)))
    pts.extend(
        [
            448.0,
            127.0,
            636.0,
            127.0,
            646.0,
            130.0,
            652.0,
            138.0,
            660.0,
            256.0,
            657.0,
            266.0,
            652.0,
            272.0,
            652.0,
            302.0,
            646.0,
            310.0,
            638.0,
            312.0,
            514.0,
            312.0,
            508.0,
            309.0,
            442.0,
            309.0,
        ]
    )
    for i in range(11):
        ang = math.radians(-38.0 - i * (104.0 / 10.0))
        pts.extend((dcx + 87.0 * math.cos(ang), dcy - 87.0 * math.sin(ang)))
    pts.extend(
        [
            298.0,
            309.0,
            232.0,
            309.0,
            226.0,
            312.0,
            102.0,
            312.0,
            94.0,
            310.0,
            88.0,
            302.0,
            88.0,
            272.0,
            83.0,
            266.0,
            80.0,
            256.0,
            88.0,
            138.0,
            94.0,
            130.0,
        ]
    )
    return pts


def audio_wave_polygon() -> list[float]:
    """Build the curved black upper audio wing housing sweeping around knobs & oval clock."""
    pts: list[float] = []
    lx, ly, lr = TUNE_KNOB_CENTER[0], TUNE_KNOB_CENTER[1], 36.0
    for i in range(13):
        ang = math.radians(118.0 + i * (124.0 / 12.0))
        pts.extend((lx + lr * math.cos(ang), ly + lr * math.sin(ang)))
    for i in range(25):
        t = i / 24.0
        x = 152.0 + (588.0 - 152.0) * t
        bell = math.exp(-(((x - 370.0) / 86.0) ** 2))
        y = 339.0 - 13.0 * bell
        pts.extend((x, y))
    rx, ry = VOL_KNOB_CENTER[0], VOL_KNOB_CENTER[1]
    for i in range(13):
        ang = math.radians(-62.0 + i * (124.0 / 12.0))
        pts.extend((rx + lr * math.cos(ang), ry + lr * math.sin(ang)))
    for i in range(25):
        t = i / 24.0
        x = 588.0 - (588.0 - 152.0) * t
        bell = math.exp(-(((x - 370.0) / 86.0) ** 2))
        y = 409.0 + 13.0 * bell
        pts.extend((x, y))
    return pts


def watch_hand_polygon(  # noqa: PLR0913
    cx: float,
    cy: float,
    angle_rad: float,
    *,
    length_x: float,
    length_y: float,
    tail: float,
    half_w: float,
) -> list[float]:
    """Build a sleek tapered baton watch hand polygon on an elliptical clock face."""
    ca, sa = math.cos(angle_rad), math.sin(angle_rad)
    px, py = -sa, ca
    tip_x, tip_y = cx + length_x * ca, cy + length_y * sa
    base_x, base_y = cx - tail * ca, cy - tail * sa
    mid_x, mid_y = cx + (length_x * 0.25) * ca, cy + (length_y * 0.25) * sa
    return [
        tip_x,
        tip_y,
        mid_x + half_w * px,
        mid_y + half_w * py,
        base_x + (half_w * 0.65) * px,
        base_y + (half_w * 0.65) * py,
        base_x - (half_w * 0.65) * px,
        base_y - (half_w * 0.65) * py,
        mid_x - half_w * px,
        mid_y - half_w * py,
    ]
